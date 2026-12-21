package com.mapinboot.demo.identity.repository;

import static org.assertj.core.api.Assertions.assertThat;

import com.mapinboot.demo.identity.model.DemoUser;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Identity 저장소 및 Fixture 관계 검증 테스트
 */
class IdentityRepositoryTest {

    private final PasswordEncoder passwordEncoder = new BCryptPasswordEncoder();
    private final String rawPassword = "demotest";

    @Test
    @DisplayName("사용자 6개 계정 구성 및 BCrypt 해시 저장 검증")
    void testUserFixturesAndBcryptHash() {
        InMemoryUserRepository userRepository = new InMemoryUserRepository(passwordEncoder);
        userRepository.initFixtures();

        assertThat(userRepository.findAll()).hasSize(6);

        // 계정별 ID, 권한, 활성 상태 검증
        DemoUser customerA = userRepository.findByUsername("customer.a").orElseThrow();
        assertThat(customerA.getUserId()).isEqualTo("USER001");
        assertThat(customerA.getRoles()).isEqualTo(Set.of("ROLE_CUSTOMER"));
        assertThat(customerA.isEnabled()).isTrue();

        DemoUser customerB = userRepository.findByUsername("customer.b").orElseThrow();
        assertThat(customerB.getUserId()).isEqualTo("USER002");
        assertThat(customerB.getRoles()).isEqualTo(Set.of("ROLE_CUSTOMER"));

        DemoUser staffA = userRepository.findByUsername("staff.a").orElseThrow();
        assertThat(staffA.getUserId()).isEqualTo("STAFF001");
        assertThat(staffA.getRoles()).isEqualTo(Set.of("ROLE_STAFF"));

        DemoUser staffB = userRepository.findByUsername("staff.b").orElseThrow();
        assertThat(staffB.getUserId()).isEqualTo("STAFF002");
        assertThat(staffB.getRoles()).isEqualTo(Set.of("ROLE_STAFF"));

        DemoUser admin = userRepository.findByUsername("bank.admin").orElseThrow();
        assertThat(admin.getUserId()).isEqualTo("ADMIN001");
        assertThat(admin.getRoles()).isEqualTo(Set.of("ROLE_BANK_ADMIN"));

        DemoUser dev = userRepository.findByUsername("mib.dev").orElseThrow();
        assertThat(dev.getUserId()).isEqualTo("DEV001");
        assertThat(dev.getRoles()).isEqualTo(Set.of("ROLE_MAP_IN_BOOT_ADMIN"));

        // BCrypt 해시 저장 및 원문 일치 검증
        userRepository.findAll().forEach(user -> {
            assertThat(user.getPasswordHash()).isNotEqualTo(rawPassword);
            assertThat(passwordEncoder.matches(rawPassword, user.getPasswordHash())).isTrue();
        });
    }

}

