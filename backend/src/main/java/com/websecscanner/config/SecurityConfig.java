package com.websecscanner.config;

import com.websecscanner.auth.AuthProperties;
import com.websecscanner.auth.LoginUserServices;
import com.websecscanner.auth.OAuthClients;
import com.websecscanner.auth.UserAccounts;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.logout.HttpStatusReturningLogoutSuccessHandler;
import com.websecscanner.i18n.I18n;
import com.websecscanner.i18n.WebLocaleResolver;
import tools.jackson.databind.json.JsonMapper;

/**
 * Session login with GitHub/Google, CSRF in a cookie read by the SPA (X-XSRF-TOKEN header) and
 * JSON errors for the API. Only the endpoints listed here are public; any other /api path needs
 * login, and anything outside /api, the OAuth2 flow, health and the API docs is denied.
 */
@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
public class SecurityConfig {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    /** Security errors happen before the DispatcherServlet resolves the language. */
    private static final WebLocaleResolver LOCALES = new WebLocaleResolver();

    @Bean
    OAuthClients oauthClients(AuthProperties properties) {
        return new OAuthClients(properties);
    }

    @Bean
    SecurityFilterChain securityFilterChain(
            HttpSecurity http, OAuthClients clients, UserAccounts accounts, I18n i18n) {
        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/actuator/health", "/actuator/health/**", "/error").permitAll()
                        .requestMatchers("/v3/api-docs", "/v3/api-docs/**", "/swagger-ui/**", "/swagger-ui.html").permitAll()
                        .requestMatchers("/oauth2/**", "/login/oauth2/**").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/config", "/api/auth/providers", "/api/me").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/scans").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/scans/*", "/api/scans/*/report.pdf", "/api/scans/*/events").permitAll()
                        .requestMatchers("/api/**").authenticated()
                        .anyRequest().denyAll())
                .csrf(csrf -> csrf.spa())
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                        .sessionFixation(fixation -> fixation.changeSessionId()))
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint((request, response, e) ->
                                problem(response, HttpStatus.UNAUTHORIZED,
                                        i18n.get(LOCALES.resolveLocale(request), "title.loginRequired"),
                                        i18n.get(LOCALES.resolveLocale(request), "error.loginRequired")))
                        .accessDeniedHandler((request, response, e) ->
                                problem(response, HttpStatus.FORBIDDEN,
                                        i18n.get(LOCALES.resolveLocale(request), "title.accessDenied"),
                                        i18n.get(LOCALES.resolveLocale(request), "error.accessDenied"))))
                .logout(logout -> logout
                        .logoutUrl("/api/auth/logout")
                        .logoutSuccessHandler(new HttpStatusReturningLogoutSuccessHandler(HttpStatus.NO_CONTENT))
                        .deleteCookies("WEBSEC_SESSION"))
                .formLogin(form -> form.disable())
                .httpBasic(basic -> basic.disable());

        if (clients.iterator().hasNext()) {
            http.oauth2Login(login -> login
                    .clientRegistrationRepository(clients)
                    .userInfoEndpoint(info -> info
                            .userService(LoginUserServices.oauth2(accounts))
                            .oidcUserService(LoginUserServices.oidc(accounts)))
                    .loginPage("/entrar")
                    .defaultSuccessUrl("/", true)
                    .failureUrl("/entrar?erro=login"));
        }
        return http.build();
    }

    private static void problem(HttpServletResponse response, HttpStatus status, String title, String detail)
            throws IOException {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(status, detail);
        problem.setTitle(title);
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write(JSON.writeValueAsString(problem));
    }
}
