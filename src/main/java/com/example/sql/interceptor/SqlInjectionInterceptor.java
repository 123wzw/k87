package com.example.sql.interceptor;

import com.example.sql.config.DataMaskingProperties;
import com.example.sql.config.WhitelistProperties;
import net.sf.jsqlparser.JSQLParserException;
import net.sf.jsqlparser.expression.Expression;
import net.sf.jsqlparser.expression.Parenthesis;
import net.sf.jsqlparser.expression.StringValue;
import net.sf.jsqlparser.expression.operators.conditional.AndExpression;
import net.sf.jsqlparser.expression.operators.conditional.OrExpression;
import net.sf.jsqlparser.expression.operators.relational.EqualsTo;
import net.sf.jsqlparser.parser.CCJSqlParserUtil;
import net.sf.jsqlparser.schema.Column;
import net.sf.jsqlparser.schema.Table;
import net.sf.jsqlparser.statement.Statement;
import net.sf.jsqlparser.statement.Statements;
import net.sf.jsqlparser.statement.delete.Delete;
import net.sf.jsqlparser.statement.drop.Drop;
import net.sf.jsqlparser.statement.insert.Insert;
import net.sf.jsqlparser.statement.select.*;
import net.sf.jsqlparser.statement.truncate.Truncate;
import net.sf.jsqlparser.statement.update.Update;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

@Component
public class SqlInjectionInterceptor implements HandlerInterceptor {

    private static final Logger logger = LoggerFactory.getLogger(SqlInjectionInterceptor.class);

    private static final Set<Class<?>> BLOCKED_ROOT_STATEMENTS = new HashSet<>();

    static {
        BLOCKED_ROOT_STATEMENTS.add(Drop.class);
        BLOCKED_ROOT_STATEMENTS.add(Truncate.class);
        BLOCKED_ROOT_STATEMENTS.add(Delete.class);
        BLOCKED_ROOT_STATEMENTS.add(Update.class);
        BLOCKED_ROOT_STATEMENTS.add(Insert.class);
    }

    @Autowired
    private WhitelistProperties whitelistProperties;

    @Autowired
    private DataMaskingProperties dataMaskingProperties;

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        if (!whitelistProperties.isEnabled()) {
            return true;
        }

        String requestUri = request.getRequestURI();
        String contextPath = request.getContextPath();
        if (contextPath != null && !contextPath.isEmpty()) {
            requestUri = requestUri.substring(contextPath.length());
        }

        if (whitelistProperties.isWhitelisted(requestUri)) {
            return true;
        }

        MutableParameterRequestWrapper wrappedRequest;
        if (request instanceof MutableParameterRequestWrapper) {
            wrappedRequest = (MutableParameterRequestWrapper) request;
        } else {
            wrappedRequest = new MutableParameterRequestWrapper(request);
        }

        Map<String, String[]> parameterMap = new HashMap<>(wrappedRequest.getParameterMap());
        for (Map.Entry<String, String[]> entry : parameterMap.entrySet()) {
            String paramName = entry.getKey();
            String[] paramValues = entry.getValue();
            if (paramValues == null) {
                continue;
            }

            String[] newValues = Arrays.copyOf(paramValues, paramValues.length);
            boolean valuesChanged = false;

            for (int i = 0; i < paramValues.length; i++) {
                String paramValue = paramValues[i];
                if (paramValue == null || paramValue.trim().isEmpty()) {
                    continue;
                }

                String decodedValue = decodeValue(paramValue);

                if (containsDangerousSqlInjection(decodedValue)) {
                    logger.warn("SQL injection attempt detected. URI: {}, Param: {}, Value: {}",
                            request.getRequestURI(), paramName, paramValue);
                    sendForbiddenResponse(response);
                    return false;
                }

                if (dataMaskingProperties.isEnabled()) {
                    String rewritten = tryRewriteSelectWithMasking(decodedValue);
                    if (rewritten != null && !rewritten.equals(paramValue)) {
                        logger.info("SQL auto-masking applied. URI: {}, Param: {}, Original: {}, Rewritten: {}",
                                request.getRequestURI(), paramName, paramValue, rewritten);
                        newValues[i] = rewritten;
                        valuesChanged = true;
                    }
                }
            }

            if (valuesChanged) {
                wrappedRequest.setParameterValues(paramName, newValues);
            }
        }

        return true;
    }

    private String tryRewriteSelectWithMasking(String input) {
        if (input == null || input.trim().isEmpty()) {
            return null;
        }

        String trimmedInput = input.trim();

        try {
            Statement stmt = CCJSqlParserUtil.parse(trimmedInput);
            if (stmt instanceof Select) {
                Select select = (Select) stmt;
                if (tryMaskSelectStatement(select)) {
                    return select.toString();
                }
            }
        } catch (JSQLParserException e) {
            String testSql = "SELECT * FROM t WHERE " + trimmedInput;
            try {
                Statement stmt = CCJSqlParserUtil.parse(testSql);
                if (stmt instanceof Select) {
                    Select select = (Select) stmt;
                    if (tryMaskSelectStatement(select)) {
                        PlainSelect plainSelect = extractPlainSelect(select);
                        if (plainSelect != null && plainSelect.getWhere() != null) {
                            return plainSelect.getWhere().toString();
                        }
                    }
                }
            } catch (JSQLParserException ex) {
                return null;
            }
        }

        return null;
    }

    private PlainSelect extractPlainSelect(Select select) {
        if (select instanceof PlainSelect) {
            return (PlainSelect) select;
        }
        if (select instanceof ParenthesedSelect) {
            return extractPlainSelect(((ParenthesedSelect) select).getSelect());
        }
        return null;
    }

    private boolean tryMaskSelectStatement(Select select) {
        if (select == null) {
            return false;
        }

        if (select instanceof SetOperationList) {
            SetOperationList setOpList = (SetOperationList) select;
            boolean modified = false;
            for (Select innerSelect : setOpList.getSelects()) {
                if (tryMaskSelectStatement(innerSelect)) {
                    modified = true;
                }
            }
            return modified;
        }

        if (select instanceof ParenthesedSelect) {
            ParenthesedSelect parenthesedSelect = (ParenthesedSelect) select;
            return tryMaskSelectStatement(parenthesedSelect.getSelect());
        }

        if (select instanceof PlainSelect) {
            return tryMaskPlainSelect((PlainSelect) select);
        }

        return false;
    }

    private boolean tryMaskPlainSelect(PlainSelect plainSelect) {
        if (plainSelect == null) {
            return false;
        }

        FromItem fromItem = plainSelect.getFromItem();
        if (!(fromItem instanceof Table)) {
            return false;
        }

        Table table = (Table) fromItem;
        String tableName = table.getName();

        List<String> allowedColumns = dataMaskingProperties.getAllowedColumns(tableName);
        if (allowedColumns == null || allowedColumns.isEmpty()) {
            return false;
        }

        List<SelectItem<?>> selectItems = plainSelect.getSelectItems();
        boolean hasSelectAll = false;
        boolean needsRewrite = false;

        for (SelectItem<?> item : selectItems) {
            if (item.getExpression() instanceof AllColumns) {
                hasSelectAll = true;
                needsRewrite = true;
                break;
            }
        }

        if (!needsRewrite && selectItems.size() != allowedColumns.size()) {
            needsRewrite = true;
        }

        if (!needsRewrite) {
            Set<String> selectedColumns = new HashSet<>();
            for (SelectItem<?> item : selectItems) {
                if (item.getExpression() instanceof Column) {
                    Column col = (Column) item.getExpression();
                    selectedColumns.add(col.getColumnName().toLowerCase());
                }
            }
            for (String allowed : allowedColumns) {
                if (!selectedColumns.contains(allowed.toLowerCase())) {
                    needsRewrite = true;
                    break;
                }
            }
            if (selectedColumns.size() > allowedColumns.size()) {
                needsRewrite = true;
            }
        }

        if (!needsRewrite) {
            return false;
        }

        List<SelectItem<?>> newSelectItems = new ArrayList<>();
        for (String colName : allowedColumns) {
            Column column = new Column(colName);
            SelectItem<Column> selectItem = new SelectItem<>(column);
            newSelectItems.add(selectItem);
        }

        plainSelect.setSelectItems(newSelectItems);
        return true;
    }

    private String decodeValue(String value) {
        try {
            String decoded = URLDecoder.decode(value, StandardCharsets.UTF_8.name());
            if (!decoded.equals(value)) {
                decoded = URLDecoder.decode(decoded, StandardCharsets.UTF_8.name());
            }
            return decoded;
        } catch (UnsupportedEncodingException e) {
            return value;
        } catch (IllegalArgumentException e) {
            return value;
        }
    }

    private boolean containsDangerousSqlInjection(String input) {
        if (input == null || input.trim().isEmpty()) {
            return false;
        }

        String trimmedInput = input.trim();

        if (containsSqlCommentSyntax(trimmedInput)) {
            return true;
        }

        if (containsMultiStatementSeparator(trimmedInput)) {
            return true;
        }

        if (tryParseAsExpressionAndCheck(trimmedInput)) {
            return true;
        }

        if (tryParseAsStatementAndCheck(trimmedInput)) {
            return true;
        }

        return false;
    }

    private boolean containsSqlCommentSyntax(String input) {
        int len = input.length();
        for (int i = 0; i < len - 1; i++) {
            char c1 = input.charAt(i);
            char c2 = input.charAt(i + 1);

            if (c1 == '-' && c2 == '-') {
                if (!isInsideStringLiteral(input, i)) {
                    return true;
                }
            }

            if (c1 == '/' && c2 == '*') {
                if (!isInsideStringLiteral(input, i)) {
                    return true;
                }
            }

            if (c1 == '*' && c2 == '/') {
                if (!isInsideStringLiteral(input, i)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean containsMultiStatementSeparator(String input) {
        int len = input.length();
        for (int i = 0; i < len; i++) {
            if (input.charAt(i) == ';') {
                boolean inString = isInsideStringLiteral(input, i);
                if (!inString) {
                    String afterSemicolon = input.substring(i + 1).trim();
                    if (!afterSemicolon.isEmpty()) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private boolean isInsideStringLiteral(String input, int position) {
        int quoteCount = 0;
        boolean escaped = false;

        for (int i = 0; i < position; i++) {
            char c = input.charAt(i);

            if (escaped) {
                escaped = false;
                continue;
            }

            if (c == '\\') {
                escaped = true;
                continue;
            }

            if (c == '\'') {
                quoteCount++;
            }
        }

        return quoteCount % 2 == 1;
    }

    private boolean tryParseAsExpressionAndCheck(String input) {
        try {
            Expression expr = CCJSqlParserUtil.parseCondExpression(input, false);
            return containsTautologyOrUnion(expr);
        } catch (JSQLParserException e) {
            return false;
        }
    }

    private boolean tryParseAsStatementAndCheck(String input) {
        String testSql = input;
        String upperInput = input.toUpperCase().trim();

        if (!startsWithSqlKeyword(upperInput)) {
            testSql = "SELECT * FROM t WHERE " + input;
        }

        try {
            Statements statements = CCJSqlParserUtil.parseStatements(testSql);
            for (Statement stmt : statements) {
                if (isDangerousRootStatement(stmt)) {
                    return true;
                }
            }
        } catch (JSQLParserException e) {
            try {
                Statement stmt = CCJSqlParserUtil.parse(testSql);
                return isDangerousRootStatement(stmt);
            } catch (JSQLParserException ex) {
                return false;
            }
        }
        return false;
    }

    private boolean startsWithSqlKeyword(String upperInput) {
        return upperInput.startsWith("SELECT")
                || upperInput.startsWith("INSERT")
                || upperInput.startsWith("UPDATE")
                || upperInput.startsWith("DELETE")
                || upperInput.startsWith("DROP")
                || upperInput.startsWith("TRUNCATE")
                || upperInput.startsWith("CREATE")
                || upperInput.startsWith("ALTER")
                || upperInput.startsWith("MERGE")
                || upperInput.startsWith("REPLACE");
    }

    private boolean isDangerousRootStatement(Statement stmt) {
        if (stmt == null) {
            return false;
        }

        for (Class<?> blockedType : BLOCKED_ROOT_STATEMENTS) {
            if (blockedType.isInstance(stmt)) {
                return true;
            }
        }

        if (stmt instanceof Select) {
            return hasTopLevelUnion((Select) stmt);
        }

        return false;
    }

    private boolean hasTopLevelUnion(Select select) {
        if (select == null) {
            return false;
        }

        if (select instanceof SetOperationList) {
            SetOperationList setOpList = (SetOperationList) select;
            for (SetOperation op : setOpList.getOperations()) {
                if (op instanceof UnionOp) {
                    return true;
                }
            }
        }

        if (select instanceof ParenthesedSelect) {
            ParenthesedSelect parenthesedSelect = (ParenthesedSelect) select;
            Select nested = parenthesedSelect.getSelect();
            if (nested instanceof SetOperationList) {
                return true;
            }
        }

        return false;
    }

    private boolean containsTautologyOrUnion(Expression expr) {
        if (expr == null) {
            return false;
        }

        if (expr instanceof StringValue) {
            return false;
        }

        if (expr instanceof OrExpression) {
            OrExpression orExpr = (OrExpression) expr;
            if (isAlwaysTrueComparison(orExpr.getLeftExpression())
                    || isAlwaysTrueComparison(orExpr.getRightExpression())) {
                return true;
            }
            return containsTautologyOrUnion(orExpr.getLeftExpression())
                    || containsTautologyOrUnion(orExpr.getRightExpression());
        }

        if (expr instanceof AndExpression) {
            AndExpression andExpr = (AndExpression) expr;
            return containsTautologyOrUnion(andExpr.getLeftExpression())
                    || containsTautologyOrUnion(andExpr.getRightExpression());
        }

        if (expr instanceof Parenthesis) {
            Parenthesis paren = (Parenthesis) expr;
            return containsTautologyOrUnion(paren.getExpression());
        }

        return false;
    }

    private boolean isAlwaysTrueComparison(Expression expr) {
        if (!(expr instanceof EqualsTo)) {
            return false;
        }

        EqualsTo equals = (EqualsTo) expr;
        Expression left = equals.getLeftExpression();
        Expression right = equals.getRightExpression();

        if (left == null || right == null) {
            return false;
        }

        if (left.getClass().equals(right.getClass())) {
            String leftStr = normalizeExpressionValue(left);
            String rightStr = normalizeExpressionValue(right);
            return leftStr.equals(rightStr) && !leftStr.isEmpty();
        }

        return false;
    }

    private String normalizeExpressionValue(Expression expr) {
        if (expr == null) {
            return "";
        }

        String str = expr.toString().trim();

        if (str.startsWith("'") && str.endsWith("'") && str.length() >= 2) {
            return str.substring(1, str.length() - 1);
        }

        return str;
    }

    private void sendForbiddenResponse(HttpServletResponse response) throws IOException {
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("{\"code\":403,\"message\":\"Forbidden: Potential SQL injection detected\"}");
        response.getWriter().flush();
    }
}
