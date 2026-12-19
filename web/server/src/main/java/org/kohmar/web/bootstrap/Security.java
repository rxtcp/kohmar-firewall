package org.kohmar.web.bootstrap;

import jakarta.servlet.DispatcherType;
import org.kohmar.web.shared.adapter.web.Access;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.Http403ForbiddenEntryPoint;
import org.springframework.security.web.csrf.CsrfException;

@Configuration
class Security {
    @Bean
    SecurityFilterChain routes(HttpSecurity http, Access access) throws Exception {
        String browser = access.browser();
        return http
                .httpBasic(Customizer.withDefaults())
                .anonymous(anonymous -> anonymous.principal(browser)
                        .authorities("ROLE_" + access.account(browser).role()))
                .csrf(csrf -> csrf.ignoringRequestMatchers("/device/v1/exchange"))
                .exceptionHandling(errors -> errors.authenticationEntryPoint(new Http403ForbiddenEntryPoint())
                        .accessDeniedHandler((request, response, denied) -> {
                            if (denied instanceof CsrfException) response.setHeader("X-Kohmar-CSRF", "refresh");
                            response.sendError(403);
                        }))
                .authorizeHttpRequests(requests -> requests
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(HttpMethod.POST, "/device/v1/exchange").permitAll()
                        .requestMatchers(HttpMethod.GET, "/", "/index.html", "/assets/**").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/devices/**").hasAnyRole("OPERATOR", "ADMIN")
                        .requestMatchers("/api/**").hasAnyRole("OBSERVER", "OPERATOR", "ADMIN")
                        .anyRequest().denyAll())
                .build();
    }
}
