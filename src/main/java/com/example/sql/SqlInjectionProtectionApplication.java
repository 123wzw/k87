package com.example.sql;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication
@EnableConfigurationProperties
public class SqlInjectionProtectionApplication {

    public static void main(String[] args) {
        SpringApplication.run(SqlInjectionProtectionApplication.class, args);
    }
}
