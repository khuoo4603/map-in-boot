package com.mapinboot.core.common;

// 모듈 간 Fact 및 Adapter 식별 계약의 단일 정의 위치
public final class MapInBootConstants {
    private MapInBootConstants() {
    }

    public static final class FactType {
        private FactType() {
        }

        public static final String ENDPOINT_MAPPING = "ENDPOINT_MAPPING";
        public static final String SERVLET_REGISTRATION = "SERVLET_REGISTRATION";
        public static final String FILTER_REGISTRATION = "FILTER_REGISTRATION";
        public static final String SECURITY_CHAIN = "SECURITY_CHAIN";
        public static final String URL_AUTHORIZATION = "URL_AUTHORIZATION";
        public static final String METHOD_AUTHORIZATION = "METHOD_AUTHORIZATION";
        public static final String JWT_USAGE = "JWT_USAGE";
        public static final String SESSION_USAGE = "SESSION_USAGE";
        public static final String HEADER_USAGE = "HEADER_USAGE";
        public static final String PRINCIPAL_USAGE = "PRINCIPAL_USAGE";
        public static final String AUTHORITY_MAPPING = "AUTHORITY_MAPPING";
        public static final String OBJECT_AUTHORIZATION = "OBJECT_AUTHORIZATION";
        public static final String BUSINESS_SECURITY_STATE = "BUSINESS_SECURITY_STATE";
        public static final String OBJECT_AUTHORIZATION_REQUIREMENT = "OBJECT_AUTHORIZATION_REQUIREMENT";
        public static final String OBJECT_ACCESS_PATH = "OBJECT_ACCESS_PATH";
        public static final String BUSINESS_STATE_EVALUATION = "BUSINESS_STATE_EVALUATION";
    }

    public static final class FactAttribute {
        private FactAttribute() {
        }

        public static final String HTTP_METHOD = "httpMethod";
        public static final String PATH = "path";
        public static final String HANDLER = "handler";
        public static final String SERVLET_NAME = "servletName";
        public static final String URL_PATTERN = "urlPattern";
        public static final String FILTER_CLASS = "filterClass";
        public static final String REGISTRATION_KIND = "registrationKind";
        public static final String CHAIN_KEY = "chainKey";
        public static final String MATCHER_TYPE = "matcherType";
        public static final String CHAIN_ORDER = "chainOrder";
        public static final String POLICY_KIND = "policyKind";
        public static final String POLICY_ORDER = "policyOrder";
        public static final String POLICY_SOURCE = "policySource";
        public static final String DECLARATION_KIND = "declarationKind";
        public static final String OPERATION = "operation";
        public static final String CODE_LOCATION = "codeLocation";
        public static final String HEADER_NAME = "headerName";
        public static final String PRINCIPAL_TYPE = "principalType";
        public static final String MAPPING_KIND = "mappingKind";
        public static final String CHECK_KIND = "checkKind";
        public static final String STATE_NAME = "stateName";
        public static final String STATE_ACTION = "stateAction";
        public static final String DECLARING_METHOD = "declaringMethod";
        public static final String REQUIREMENT_KEY = "requirementKey";
        public static final String PATH_OUTCOME = "pathOutcome";
        public static final String COVERAGE = "coverage";
        public static final String API_OWNER = "apiOwner";
        public static final String API_NAME = "apiName";
        public static final String API_DESCRIPTOR = "apiDescriptor";
        public static final String API_TYPE = "apiType";
        public static final String ANNOTATION_TYPE = "annotationType";
        public static final String AUTHORITY_OPERATOR = "authorityOperator";
        public static final String CLAIM_NAME = "claimName";
        public static final String CREDENTIAL_SOURCE = "credentialSource";
        public static final String EXPRESSION_KIND = "expressionKind";
        public static final String FILTER_ORDER = "filterOrder";
        public static final String MATCHER_CLASS = "matcherClass";
        public static final String MATCHER_CONDITION = "matcherCondition";
        public static final String METHOD_SECURITY_INFRASTRUCTURE = "methodSecurityInfrastructure";
        public static final String OBSERVATION_KIND = "observationKind";
        public static final String OCCURRENCE = "occurrence";
        public static final String PATH_PATTERN_SETTINGS = "pathPatternSettings";
        public static final String POLICY_MATCHER_CONDITION = "policyMatcherCondition";
        public static final String POLICY_MATCHER_TYPE = "policyMatcherType";
        public static final String PRINCIPAL_SOURCE = "principalSource";
        public static final String PROXY_BEAN_NAME = "proxyBeanName";
        public static final String REGISTRATION_NAME = "registrationName";
        public static final String REQUIRED_AUTHORITY = "requiredAuthority";
        public static final String RESOURCE_TYPE = "resourceType";
        public static final String SERVLET_CLASS = "servletClass";
        public static final String SERVLET_NAMES = "servletNames";
        public static final String SOURCE_KIND = "sourceKind";
        public static final String URL_PATTERNS = "urlPatterns";
        public static final String REQUIREMENT_KIND = "requirementKind";
        public static final String HANDLER_MAPPING = "handlerMapping";
        public static final String MVC_PATH_PATTERN_SETTINGS = "mvcPathPatternSettings";
    }

    public static final class AdapterId {
        private AdapterId() {
        }

        public static final String STARTER_ENDPOINT_MAPPING = "starter-endpoint-mapping";
        public static final String STARTER_SERVLET_FILTER = "starter-servlet-filter";
        public static final String STARTER_SERVLET_REGISTRATION = "starter-servlet-registration";
    }

    public static final class GraphAttribute {
        private GraphAttribute() {
        }

        public static final String FACT_TYPE = "factType";
    }

    public static final class RegistrationKind {
        private RegistrationKind() {
        }

        public static final String SERVLET = "SERVLET";
        public static final String SECURITY = "SECURITY";
    }

    public static final class RelationAttribute {
        private RelationAttribute() {
        }

        public static final String FLOW_KIND = "flowKind";
        public static final String SECURITY_KIND = "securityKind";
    }

    public static final class RelationSecurityKind {
        private RelationSecurityKind() {
        }

        public static final String AUTHORIZATION = "AUTHORIZATION";
    }

    public static final class RelationFlowKind {
        private RelationFlowKind() {
        }

        public static final String HANDLER = "HANDLER";
    }

    public static final class StateAction {
        private StateAction() {
        }

        public static final String PRODUCES = "PRODUCES";
        public static final String REQUIRES = "REQUIRES";
    }
}
