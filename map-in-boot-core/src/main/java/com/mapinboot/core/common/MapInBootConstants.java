package com.mapinboot.core.common;

import java.util.Set;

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
        public static final String FRAMEWORK_OBJECT = "FRAMEWORK_OBJECT";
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
        public static final String OBJECT_KIND = "objectKind";
        public static final String SITE_KEY = "siteKey";
        public static final String OWNER_CONFIDENCE = "ownerConfidence";
    }

    public static final class FrameworkObjectKind {
        private FrameworkObjectKind() {
        }

        public static final String BEAN_REGISTRATION = "BEAN_REGISTRATION";
        public static final String INJECTION_SITE = "INJECTION_SITE";
        public static final String PROXY_EXPOSURE = "PROXY_EXPOSURE";
        public static final String SERVLET_CONTEXT = "SERVLET_CONTEXT";
        public static final String SERVLET_REGISTRATION = "SERVLET_REGISTRATION";
        public static final String FILTER_REGISTRATION = "FILTER_REGISTRATION";
        public static final String LISTENER_REGISTRATION = "LISTENER_REGISTRATION";
        public static final String REQUEST_TYPE = "REQUEST_TYPE";
        public static final String RESPONSE_TYPE = "RESPONSE_TYPE";
        public static final String SESSION_TYPE = "SESSION_TYPE";
        public static final String MODEL_ATTRIBUTE = "MODEL_ATTRIBUTE";
        public static final String LOGICAL_VIEW = "LOGICAL_VIEW";
        public static final String JSP_PAGE = "JSP_PAGE";
        public static final String SCOPE_DECLARATION = "SCOPE_DECLARATION";
        public static final String LIFECYCLE_DECLARATION = "LIFECYCLE_DECLARATION";
        public static final String WEB_API_USAGE = "WEB_API_USAGE";

        private static final Set<String> SUPPORTED = Set.of(BEAN_REGISTRATION, INJECTION_SITE, PROXY_EXPOSURE,
                SERVLET_CONTEXT, SERVLET_REGISTRATION, FILTER_REGISTRATION, LISTENER_REGISTRATION,
                REQUEST_TYPE, RESPONSE_TYPE, SESSION_TYPE, MODEL_ATTRIBUTE, LOGICAL_VIEW, JSP_PAGE,
                SCOPE_DECLARATION, LIFECYCLE_DECLARATION, WEB_API_USAGE);

        public static boolean supports(String value) {
            return value != null && SUPPORTED.contains(value);
        }
    }

    public static final class FrameworkRelationKind {
        private FrameworkRelationKind() {
        }

        public static final String OWNS = "OWNS";
        public static final String MANAGES = "MANAGES";
        public static final String DEPENDS_ON = "DEPENDS_ON";
        public static final String DECLARES_INJECTION_SITE = "DECLARES_INJECTION_SITE";
        public static final String INJECTS = "INJECTS";
        public static final String CANDIDATE_TARGET = "CANDIDATE_TARGET";
        public static final String PROXY_EXPOSES = "PROXY_EXPOSES";
        public static final String MAPS_TO = "MAPS_TO";
        public static final String FILTERS = "FILTERS";
        public static final String HANDLES = "HANDLES";
        public static final String USES_ATTRIBUTE = "USES_ATTRIBUTE";
        public static final String RENDERS_VIEW = "RENDERS_VIEW";
        public static final String FORWARDS_TO = "FORWARDS_TO";
        public static final String INCLUDES = "INCLUDES";
        public static final String REDIRECTS_TO = "REDIRECTS_TO";
        public static final String ERROR_DISPATCHES_TO = "ERROR_DISPATCHES_TO";
        public static final String DECLARES_LIFECYCLE = "DECLARES_LIFECYCLE";

        private static final Set<String> SUPPORTED = Set.of(OWNS, MANAGES, DEPENDS_ON, DECLARES_INJECTION_SITE,
                INJECTS, CANDIDATE_TARGET, PROXY_EXPOSES, MAPS_TO, FILTERS, HANDLES, USES_ATTRIBUTE,
                RENDERS_VIEW, FORWARDS_TO, INCLUDES, REDIRECTS_TO, ERROR_DISPATCHES_TO, DECLARES_LIFECYCLE);

        public static boolean supports(String value) {
            return value != null && SUPPORTED.contains(value);
        }
    }

    public static final class FrameworkObjectAttribute {
        private FrameworkObjectAttribute() {
        }

        public static final String OWNER_CONTEXT_ID = "ownerContextId";
        public static final String OWNER_KEY = "ownerKey";
        public static final String OWNER_SUBJECT_KEY = "ownerSubjectKey";
        public static final String REGISTRATION_NAME = "registrationName";
        public static final String ACTUAL_REGISTRATION_NAME = "actualRegistrationName";
        public static final String REGISTRATION_ROLE = "registrationRole";
        public static final String ALIAS_COUNT = "aliasCount";
        public static final String ALIAS_PREFIX = "alias.";
        public static final String DECLARED_TYPE = "declaredType";
        public static final String DEPENDENCY_TYPE = "dependencyType";
        public static final String TYPE_COUNT = "typeCount";
        public static final String TYPE_PREFIX = "type.";
        public static final String EXPOSED_TYPE = "exposedType";
        public static final String TARGET_TYPE = "targetType";
        public static final String FACTORY_METHOD = "factoryMethod";
        public static final String FACTORY_METHOD_NAME = "factoryMethodName";
        public static final String FACTORY_BEAN_NAME = "factoryBeanName";
        public static final String PRODUCT_TYPE = "productType";
        public static final String SCOPE = "scope";
        public static final String PRIMARY = "primary";
        public static final String AUTOWIRE_CANDIDATE = "autowireCandidate";
        public static final String LAZY = "lazy";
        public static final String SYNTHETIC = "synthetic";
        public static final String INSTANTIATED = "instantiated";
        public static final String FACTORY_BEAN = "factoryBean";
        public static final String INFRASTRUCTURE_KIND = "infrastructureKind";
        public static final String DEPENDS_ON_COUNT = "dependsOnCount";
        public static final String DEPENDS_ON_PREFIX = "dependsOn.";
        public static final String DEPENDENCY_COUNT = "dependencyCount";
        public static final String DEPENDENCY_PREFIX = "dependency.";
        public static final String PARENT_OWNER_COUNT = "parentOwnerCount";
        public static final String PARENT_OWNER_PREFIX = "parentOwner.";
        public static final String SITE_KIND = "siteKind";
        public static final String DECLARING_CLASS = "declaringClass";
        public static final String MEMBER_NAME = "memberName";
        public static final String MEMBER_DESCRIPTOR = "memberDescriptor";
        public static final String PARAMETER_INDEX = "parameterIndex";
        public static final String GENERIC_TYPE = "genericType";
        public static final String REQUIRED = "required";
        public static final String QUALIFIER_COUNT = "qualifierCount";
        public static final String QUALIFIER_PREFIX = "qualifier.";
        public static final String DEFERRED = "deferred";
        public static final String PROXY_KIND = "proxyKind";
        public static final String PROXY_INTERFACE_COUNT = "proxyInterfaceCount";
        public static final String PROXY_INTERFACE_PREFIX = "proxyInterface.";
        public static final String PROXY_TARGET_TYPE = "proxyTargetType";
        public static final String PROXY_TARGET_BEAN_NAME = "proxyTargetBeanName";
        public static final String ADVICE_EXECUTION = "adviceExecution";
        public static final String CONTEXT_PATH = "contextPath";
        public static final String MAPPING_COUNT = "mappingCount";
        public static final String MAPPING_PREFIX = "mapping.";
        public static final String MAPPING_KIND_PREFIX = "mappingKind.";
        public static final String LOAD_ON_STARTUP = "loadOnStartup";
        public static final String LOAD_ON_STARTUP_SOURCE = "loadOnStartupSource";
        public static final String LOAD_ON_STARTUP_CONDITION = "loadOnStartupCondition";
        public static final String ASYNC_SUPPORTED = "asyncSupported";
        public static final String DISPATCHER_TYPES = "dispatcherTypes";
        public static final String FILTER_ORDER = "filterOrder";
        public static final String FILTER_ORDER_SOURCE = "filterOrderSource";
        public static final String FILTER_ORDER_KIND = "filterOrderKind";
        public static final String EVENT_DOMAIN_COUNT = "eventDomainCount";
        public static final String EVENT_DOMAIN_PREFIX = "eventDomain.";
        public static final String ATTRIBUTE_SCOPE = "attributeScope";
        public static final String ATTRIBUTE_NAME = "attributeName";
        public static final String TARGET_PATH = "targetPath";
        public static final String TARGET_STATUS = "targetStatus";
        public static final String CALL_CONFIDENCE = "callConfidence";
        public static final String CONTINUATION = "continuation";
        public static final String HANDLER_BEAN_NAME = "handlerBeanName";
        public static final String HANDLER_CANONICAL_BEAN_NAME = "handlerCanonicalBeanName";
        public static final String HANDLER_BEAN_CONTEXT_ID = "handlerBeanContextId";
        public static final String HANDLER_TYPE = "handlerType";
        public static final String HANDLER_CODE_LOCATION = "handlerCodeLocation";
        public static final String DECLARED_NAME = "declaredName";
        public static final String NAME_STATUS = "nameStatus";
        public static final String BOUNDARY_KIND = "boundaryKind";
        public static final String DIRECTIVE_KIND = "directiveKind";
        public static final String RESPONSE_KIND = "responseKind";
        public static final String RETURN_TYPE = "returnType";
        public static final String GENERIC_RETURN_TYPE = "genericReturnType";
        public static final String VIEW_NAME = "viewName";
        public static final String VIEW_NAME_STATUS = "viewNameStatus";
        public static final String VIEW_RESOLVER_TYPE = "viewResolverType";
        public static final String VIEW_RESOLVER_COUNT = "viewResolverCount";
        public static final String VIEW_RESOLVER_PREFIX = "viewResolver.";
        public static final String VIEW_RESOLVER_CONTEXT_ID = "viewResolverContextId";
        public static final String VIEW_PREFIX = "viewPrefix";
        public static final String VIEW_SUFFIX = "viewSuffix";
        public static final String RESOURCE_PATH = "resourcePath";
        public static final String RESOURCE_STATUS = "resourceStatus";
        public static final String REQUEST_BOUNDARY = "requestBoundary";
        public static final String METHOD_TRANSITION = "methodTransition";
        public static final String DISPATCHER_TYPE = "dispatcherType";
        public static final String POSSIBILITY = "possibility";
        public static final String DYNAMIC_MODEL_ATTRIBUTE_COUNT = "dynamicModelAttributeCount";
        public static final String SCOPE_DOMAIN = "scopeDomain";
        public static final String SCOPE_SOURCE = "scopeSource";
        public static final String SCOPE_MANAGEMENT = "scopeManagement";
        public static final String LIFECYCLE_KIND = "lifecycleKind";
        public static final String CALLBACK_KIND = "callbackKind";
        public static final String DECLARATION_SOURCE = "declarationSource";
        public static final String MANAGEMENT_CONDITION = "managementCondition";
        public static final String EXECUTION_STATUS = "executionStatus";
        public static final String CREATION_CONDITION = "creationCondition";
        public static final String LIFECYCLE_CALLBACK_COUNT = "lifecycleCallbackCount";
        public static final String LIFECYCLE_CALLBACK_PREFIX = "lifecycleCallback.";
        public static final String JSP_METADATA_STATUS = "jspMetadataStatus";
        public static final String JSP_USE_BEAN_COUNT = "jspUseBeanCount";
        public static final String JSP_INCLUDE_COUNT = "jspIncludeCount";
        public static final String JSP_INCLUDE_PREFIX = "jspInclude.";
        public static final String JSP_FORWARD_COUNT = "jspForwardCount";
        public static final String JSP_FORWARD_PREFIX = "jspForward.";
    }

    public static final class AdapterId {
        private AdapterId() {
        }

        public static final String STARTER_ENDPOINT_MAPPING = "starter-endpoint-mapping";
        public static final String STARTER_SERVLET_FILTER = "starter-servlet-filter";
        public static final String STARTER_SERVLET_REGISTRATION = "starter-servlet-registration";
        public static final String STARTER_BEAN_REGISTRATION = "starter-bean-registration";
        public static final String STARTER_BEAN_DEPENDENCY = "starter-bean-dependency";
        public static final String STARTER_SERVLET_LISTENER = "starter-servlet-listener";
        public static final String STARTER_SERVLET_STRUCTURE = "starter-servlet-structure";
        public static final String STARTER_MVC_BOUNDARY = "starter-mvc-boundary";
        public static final String STARTER_SCOPE_LIFECYCLE = "starter-scope-lifecycle";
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
        public static final String RELATION_KIND = "relationKind";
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
