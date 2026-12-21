package com.mapinboot.security.common;

import com.mapinboot.security.common.SecurityConstants;
// Security 분석에서 공통으로 사용하는 타입·식별·속성 계약
public final class SecurityConstants {
    private SecurityConstants() {
    }

    public static final class BytecodeType {
        private BytecodeType() {
        }

        public static final String JWT = "org/springframework/security/oauth2/jwt/Jwt";
        public static final String JWT_DECODER = "org/springframework/security/oauth2/jwt/JwtDecoder";
        public static final String NIMBUS_JWT_DECODER = "org/springframework/security/oauth2/jwt/NimbusJwtDecoder";
        public static final String JWT_DECODERS = "org/springframework/security/oauth2/jwt/JwtDecoders";
        public static final String JWT_VALIDATORS = "org/springframework/security/oauth2/jwt/JwtValidators";
        public static final String AUTHENTICATION = "org/springframework/security/core/Authentication";
        public static final String SECURITY_CONTEXT = "org/springframework/security/core/context/SecurityContext";
        public static final String SIMPLE_GRANTED_AUTHORITY =
                "org/springframework/security/core/authority/SimpleGrantedAuthority";
        public static final String BEARER_TOKEN_AUTH_FILTER =
                "org/springframework/security/oauth2/server/resource/web/authentication/BearerTokenAuthenticationFilter";
        public static final String HTTP_SERVLET_REQUEST = "jakarta/servlet/http/HttpServletRequest";
        public static final String HTTP_SESSION = "jakarta/servlet/http/HttpSession";
        public static final String RESPONSE_ENTITY = "org/springframework/http/ResponseEntity";
        public static final String HTTP_STATUS = "org/springframework/http/HttpStatus";
        public static final String JAVA_MAP = "java/util/Map";
    }

    public static final class BytecodeDescriptor {
        private BytecodeDescriptor() {
        }

        public static final String NO_ARGS_STRING = "()Ljava/lang/String;";
        public static final String NO_ARGS_BOOLEAN = "()Z";
        public static final String STRING_ARGUMENT_VOID = "(Ljava/lang/String;)V";
    }

    public static final class AdapterId {
        private AdapterId() {
        }

        public static final String SECURITY_CHAIN = "security-chain";
        public static final String SECURITY_ENDPOINT_CHAIN_MATCHING = "security-endpoint-chain-matching";
        public static final String SECURITY_METHOD_AUTHORIZATION = "security-method-authorization";
        public static final String SECURITY_HEADER_USAGE = "security-header-usage";
        public static final String SECURITY_JWT_USAGE = "security-jwt-usage";
        public static final String SECURITY_METHOD_AUTHORIZATION_ANALYSIS = "security-method-authorization-analysis";
        public static final String SECURITY_PRINCIPAL_USAGE = "security-principal-usage";
        public static final String SECURITY_SESSION_USAGE = "security-session-usage";
    }

    public static final class FactAttribute {
        private FactAttribute() {
        }

        public static final String AUTH_CHECK = "authCheck";
        public static final String AUTH_DATA = "authData";
        public static final String AUTH_TYPE = "authType";
        public static final String CODE_PATTERN = "codePattern";
        public static final String FILTER_CHAIN_CONTINUATION = "filterChainContinuation";
        public static final String FILTER_ROLE = "filterRole";
        public static final String UNAUTHENTICATED_ACTION = "unauthenticatedAction";
        public static final String CREDENTIAL_API_DESCRIPTOR = "credentialApiDescriptor";
        public static final String CREDENTIAL_API_NAME = "credentialApiName";
        public static final String CREDENTIAL_API_OWNER = "credentialApiOwner";
        public static final String CREDENTIAL_CODE_LOCATION = "credentialCodeLocation";
        public static final String BEAN_NAME = "beanName";
        public static final String TARGET_CLASS = "targetClass";
        public static final String PROXY_DETECTED = "proxyDetected";
        public static final String CLAIM = "claim";
    }

    public static final class RelationAttribute {
        private RelationAttribute() {
        }

        public static final String INVOCATION_KIND = "invocationKind";
        public static final String PROXY_APPLICABILITY = "proxyApplicability";
    }
}
