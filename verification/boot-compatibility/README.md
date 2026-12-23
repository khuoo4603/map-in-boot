# Boot 소비 앱 호환성 검증

하나의 Java 21 소비 앱 소스와 JSP를 Maven·Gradle 빌드에 함께 사용한다. 데이터베이스와 Redis는 사용하지 않는다. SDK 없는 대조군, Starter, 선택 Security, 독립 Host Security 조합을 확인한다.

## 실행

저장소 루트에서 아래 명령을 실행한다.

```bash
python verification/boot-compatibility/run.py --scenario preflight --run-id bootcompat-local-20261222-01
python verification/boot-compatibility/run.py --mode strict --scenario build --tool all --run-id bootcompat-local-20261222-01
python verification/boot-compatibility/run.py --mode strict --scenario build --tool all --run-id bootcompat-local-20261222-01 --skip-publish
python verification/boot-compatibility/run.py --mode strict --scenario dependencies --run-id bootcompat-local-20261222-01 --skip-publish
python verification/boot-compatibility/run.py --mode strict --scenario runtime --run-id bootcompat-local-20261222-01
python verification/boot-compatibility/run.py --scenario cleanup --run-id bootcompat-local-20261222-01
```

Windows Git Bash에서는 Docker가 `/workspace` 같은 컨테이너 경로를 Windows 경로로 바꾸지 않도록 `export MSYS_NO_PATHCONV=1`을 먼저 설정한 뒤 같은 Python 명령을 사용한다. Python 3, Docker Desktop의 Linux 컨테이너, Java 21, Git Bash와 네트워크 연결이 필요하다. Linux에서는 `python3`로 실행할 수 있다. fixture의 Gradle 빌드는 저장소의 Gradle Wrapper 8.14를 사용하고 별도 Gradle 사용자 캐시를 둔다. Maven 3.10.3은 고정 digest의 Java 21 컨테이너에서 실행한다.

`--variant`를 반복 지정하면 필요한 조합만 빌드할 수 있다. 유효한 값은 `control`, `host-security`, `starter`, `starter-host-security`, `security`, `security-host-security`이다. 기본 실행은 여섯 조합을 Maven·Gradle 양쪽에서 빌드한다. 모든 테스트 출력, WAR, 의존성 격리 캐시, Snapshot은 무시 대상 `build/boot-compatibility/runs/<run-id>/` 아래에 둔다.

`--mode baseline`은 기존 호출 호환을 위한 별칭이며 `strict`와 같은 필수 검증을 수행한다. 일반 실행은 `strict`를 사용한다.

Starter 의존성만 추가해도 분석과 WEB Controller가 자동 등록된다. `mapinboot.web.enabled=false`를 명시하면 WEB을 끌 수 있고, 기본 인증 방식은 `HOST`, 기본 역할은 `MAP_IN_BOOT_ADMIN`이다. WEB 등록은 외부 네트워크 공개나 익명 접근 허용을 뜻하지 않으며, HOST 방식의 실제 접근에는 Host Security가 해당 역할을 승인해야 한다.

## 검증 환경

| 도구 | 고정 버전 | Linux amd64 digest |
| --- | --- | --- |
| Gradle | 저장소 Wrapper 8.14 | Wrapper의 `gradle-wrapper.properties` |
| Maven | 3.10.3, Eclipse Temurin Java 21 | `sha256:5f62c5e5b422bad76e19540c6cbc210e03ad56358e82940175899259e323916c` |
| 외부 컨테이너 | Tomcat 11.0.30, Eclipse Temurin Java 21 | `sha256:aa98f845f9c44488e35bea4f8d8ec72035d6e91b5c6a30eeeb6ec86360fa740e` |
| 브라우저 | Playwright 1.66.0 | `sha256:53d5d5e3cd8179ce4918b00797931f5bc2c4ea4963349bef423e6d43628308e9` |

이미지는 `run.py`에 태그와 amd64 digest를 함께 고정한다. 검증 전 이미 존재하는 Docker 리소스는 사용하거나 제거하지 않는다. 실행 네트워크·볼륨·컨테이너에는 run ID label을 붙인다. 정리도 해당 label과 리소스 ID를 다시 확인한 항목으로 제한한다.

## 빌드 조합

| 조합 | SDK Starter | SDK Security | Host Security |
| --- | --- | --- | --- |
| `control` | 없음 | 없음 | 없음 |
| `host-security` | 없음 | 없음 | 있음 |
| `starter` | 있음 | 없음 | 없음 |
| `starter-host-security` | 있음 | 없음 | 있음 |
| `security` | 있음 | 있음 | 없음 |
| `security-host-security` | 있음 | 있음 | 있음 |

SDK는 기존 `publishAllPublicationsToBuildLocalRepository` task와 `releaseVersion=0.1.2-SNAPSHOT`으로 게시한다. 소비자는 SDK Group만 run별 로컬 파일 Repository에서 찾는다. Maven 로컬 Repository는 이번 실행에서만 쓰고 Snapshot을 갱신한다. Gradle은 `exclusiveContent`로 같은 Group의 외부 Repository 조회를 차단한다. Maven은 해당 파일 Repository에서만 Snapshot을 허용하며 Maven Central의 기본 Snapshot 비활성 설정을 유지한다. 실행별 산출물의 SHA-256과 소비 WAR 내부 SDK JAR을 비교한다.

plain WAR와 실행 WAR의 WEB-INF 라이브러리 구성을 확인한다. Java class major 65, 외부 WAR의 Tomcat/Servlet API 부재, 실행 WAR의 `WEB-INF/lib-provided`, JSP 리소스를 검사한다. `runtime` 시나리오는 Java 21 실행 컨테이너와 Tomcat 11에서 REST/JSP 표식, Host Security 인증, 현재 분석 상태 및 이전 실행에서 복원한 Snapshot을 확인한다. 같은 외부 Tomcat JVM에서 SDK WAR를 undeploy/redeploy하고 JVM 시작 식별자, 분석 Instance ID, 종료 thread dump와 Tomcat 로그도 기록한다. `cleanup`은 기록된 실행 Label이 다시 일치하는 컨테이너·네트워크·Maven 캐시만 제거하고 이미지는 보존한다.

`dependencies` 시나리오는 여섯 조합의 Maven effective POM·dependency tree와 Gradle compile/runtime/provided 그래프를 저장하고, 각 도구의 대조군과 비교해 Host 좌표·버전·scope 보존 및 허용 SDK 의존성 추가를 검사한다. 주요 라이브러리의 `dependencyInsight` 선택 이유도 개별 로그에 남긴다. Java21 Host Security 호출 지점의 SDK Fact와 Evidence 연결은 `runtime` 시나리오에서 확인한다.

## 결과와 정리

각 명령은 `build/boot-compatibility/runs/<run-id>/logs/`에 종료 코드가 포함된 로그를 남긴다. 실패 로그를 먼저 확인하고, 실행 소유 label이 붙은 Docker 네트워크·볼륨·컨테이너만 정리한다. 기존 Demo Compose는 실행하지 않는다. 학교 프로젝트 로그가 없어 학교 오류의 원인은 확인된 것으로 기록하지 않는다.
