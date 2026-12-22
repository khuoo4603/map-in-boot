package verification.bootcompatibility;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class HostSecurityConfiguration {
    @Bean
    InMemoryUserDetailsManager hostUsers(
            @Value("${fixture.host-security.username:host-viewer}") String username,
            @Value("${fixture.host-security.password:fixture-only-password}") String password) {
        return new InMemoryUserDetailsManager(User.withUsername(username)
                .password("{noop}" + password)
                .roles("HOST_USER", "MAP_IN_BOOT_ADMIN")
                .build(), User.withUsername("host-readonly")
                        .password("{noop}fixture-readonly-password")
                        .roles("HOST_USER")
                        .build());
    }

    @Bean
    SecurityFilterChain hostSecurityFilterChain(
            HttpSecurity http,
            @Value("${fixture.host-security.auth-mode:HOST}") String authMode,
            @Value("${fixture.host-security.required-role:MAP_IN_BOOT_ADMIN}") String requiredRole) throws Exception {
        http.authorizeHttpRequests(authorize -> {
            authorize.requestMatchers("/host/secure").hasRole("HOST_USER");
            if ("HOST".equalsIgnoreCase(authMode)) {
                authorize.requestMatchers("/mapinboot/**").hasRole(requiredRole);
            } else {
                authorize.requestMatchers("/mapinboot/**").permitAll();
            }
            authorize.anyRequest().permitAll();
        });
        http.httpBasic(Customizer.withDefaults());
        http.csrf(csrf -> csrf.ignoringRequestMatchers(
                "/mapinboot/api/auth/login", "/mapinboot/api/auth/logout"));
        return http.build();
    }
}
