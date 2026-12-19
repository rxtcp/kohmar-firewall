package org.kohmar.web;

import java.nio.file.Path;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@org.springframework.scheduling.annotation.EnableScheduling
@SpringBootApplication
public class KohmarWeb {
    public static void main(String[] args) {
        SpringApplication.run(KohmarWeb.class, args);
    }

    @Bean
    WebMvcConfigurer frontend(@Value("${kohmar.frontend}") Path frontend) {
        String directory = frontend.toAbsolutePath().normalize().toUri().toString();
        return new WebMvcConfigurer() {
            @Override
            public void addResourceHandlers(ResourceHandlerRegistry registry) {
                String root = directory.endsWith("/") ? directory : directory + "/";
                registry.addResourceHandler("/index.html").addResourceLocations(root);
                registry.addResourceHandler("/assets/**").addResourceLocations(root + "assets/");
            }

            @Override
            public void addViewControllers(org.springframework.web.servlet.config.annotation.ViewControllerRegistry registry) {
                registry.addRedirectViewController("/", "/index.html").setKeepQueryParams(true);
            }
        };
    }
}
