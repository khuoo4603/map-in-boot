# Map in Boot Release Notes

`0.1.0`과 `0.1.1`은 공개된 버전입니다. 이 Release Notes는 `0.1.2` 릴리즈 정보를 기록합니다. `0.1.2` Maven Central 공개 여부는 실제 발행 후 확인합니다.

## 포함 범위

- Java 17 기반 Core, Spring Boot Starter, 선택형 Spring Security 분석 모듈
- Spring MVC Servlet 구성 수집과 인증·인가 구조 Graph
- Snapshot, Evidence, Finding 및 네트워크·설정 불확실성 표시
- `전체 Flow Map`, `기능별 상세 Flow Map`, `전체 취약점 진단 Flow Map`, `기능별 상세 취약점 확인` 화면
- Snapshot 보관, SDK WEB 접근 제어, 선택형 `HOST`·`PASSWORD`·`NONE` 인증

## 배포 좌표

| 모듈 | Maven 좌표 |
| --- | --- |
| Core | `io.github.khuoo4603:map-in-boot-core:0.1.1` |
| Starter | `io.github.khuoo4603:map-in-boot-starter:0.1.1` |
| Security | `io.github.khuoo4603:map-in-boot-security:0.1.1` |

`0.1.1` 좌표는 Maven Central에서 설치할 수 있습니다. `0.1.2`는 공개 전까지 로컬 검증에만 사용합니다. 설치 전제와 예제는 [SDK 사용 가이드](README.md)에서 확인할 수 있습니다.

## 지원 기준

- Java 17
- Gradle Wrapper 8.14
- Spring Boot 4.0.9
- Spring Framework 7.0.10
- Spring Security 7.0.8
- Spring MVC Servlet 애플리케이션

다른 프레임워크 버전, 비 Servlet 환경, 다중 서비스 통합은 이 릴리즈에서 검증하거나 지원한다고 보장하지 않습니다.

## 인증 기본값

Starter 기본값은 SDK 활성화, WEB 비활성화, 유효 인증 모드 `HOST`입니다. Demo Compose는 SDK 활성화, WEB 비활성화, 기본 인증 모드 `NONE`을 사용합니다. Demo에서 WEB을 명시적으로 켜면 로그인 화면 없이 SDK를 확인할 수 있습니다. 외부 애플리케이션에서 `PASSWORD`를 선택할 때는 환경변수로 비밀번호를 주입해야 하며 비밀번호가 비어 있으면 보호 데이터를 허용하지 않습니다. 금융 Demo 사용자 인증은 SDK 인증과 별도입니다.

## 분석 한계

분석 결과는 실행 시 수집 가능한 Spring 구성과 코드 구조를 기반으로 합니다. 실제 사용자 요청의 전체 Trace를 기록하지 않으며, 모든 취약점을 탐지하거나 보안 상태를 보증하지 않습니다. Snapshot의 수집 범위와 분석 상태, Finding Evidence를 함께 확인해야 합니다.

## v0.1.0 공개 내역

GitHub Release API에서 정식 Release 상태와 Binary JAR 세 개를 확인했습니다. Maven Central의 `0.1.0` 좌표도 공개되어 있습니다. 이 문서에는 `0.1.0`의 빌드·테스트·소비 앱·Demo 검증 원본 기록이 없으므로, 해당 항목의 통과 여부는 기재하지 않습니다.

## v0.1.2

- Servlet Filter 적용 순서와 Security 위임 지점, Graph Timeline 및 요청 흐름 이동 경로 정합성 개선
- URL Matcher와 Method Security 분석, 객체 인가 및 공개 Endpoint의 근거 기반 Finding 판정 개선
- Current Snapshot과 보존 Snapshot의 상태 및 수집 시각 구분
- 사용자 제공 이전 실행 결과: V02~V09 8개와 V10을 포함한 전체 10개 중 9개 탐지, CONFIRMED 4건, LIKELY 5건, Normal Demo Finding 0건, 집중 회귀 테스트 76개 통과
- 분석 상태는 PARTIAL이며 V01은 미탐지. V10은 단일 서비스 객체 인가 분석으로 탐지했으며 MSA 통합 분석은 지원하지 않음

최종 발행 대상 Commit의 빌드, 소비 앱, 서명 및 Bundle 검증은 발행 전에 다시 확인해야 합니다.

## v0.1.1 후보 검증 기록

후보 변경에는 SDK 버전 메타데이터 정합성, 복합 Graph 노드 배치, Snapshot 기본 경로와 Demo 볼륨 분리, 사용자 가이드 갱신이 포함됩니다. Graph 교차 수는 비교 대상 여섯 서비스 집계에서 `840`건에서 `791`건으로 줄었습니다(5.8%). 경로 선분은 `1,917`개에서 `1,797`개로 줄었습니다(6.3%). Vulnerable Account의 교차는 `266`건에서 `279`건으로 늘었고, Vulnerable Account에 남은 막힌 통로 교차 2건은 해결되지 않았습니다.

JDK 17 기준 Clean Build와 Java 테스트 447건, JavaScript 테스트 303건이 통과했습니다. 독립 Gradle 소비 앱에서 `0.1.1` SDK를 실행했고 Snapshot의 `sdkVersion`을 확인했습니다. 0.1.1 후보 Artifact를 사용한 Normal·Vulnerable Demo 여섯 서비스의 Status·Snapshot 요청은 모두 HTTP 200이었습니다. Finding 수는 Normal Main/Identity/Account `0/0/0`, Vulnerable Main/Identity/Account `1/2/2`였습니다. 여섯 서비스의 분석 상태는 `PARTIAL`이므로 결과와 수집 범위를 함께 확인해야 합니다. Status ID와 Snapshot ID가 일치했고 Graph 및 Finding 참조 누락은 없었습니다. 후보 Maven Artifact 15개와 체크섬 60개의 실제 값을 대조해 일치 여부를 확인했습니다.

후보 검증 당시 Maven 소비 앱과 Portfolio 검증은 수행하지 않았고 GPG 서명 검증도 완료되지 않았습니다. 이후 `0.1.1`은 Maven Central과 GitHub Release에 공개되었습니다.

## 라이선스와 외부 고지

프로젝트 라이선스는 Apache License 2.0입니다. 정적 리소스에 포함된 ELK.js는 Eclipse Public License 2.0 고지를 포함합니다. 배포 시 각 라이선스 고지를 함께 확인합니다.

실제 공개 발행 절차는 [README의 릴리즈 발행 절차](README.md#릴리즈-발행)를 따릅니다.
