package verification.bootcompatibility;

import java.util.Map;
import org.springframework.context.ApplicationContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DevtoolsContextProbe {
    private final ApplicationContext applicationContext;

    public DevtoolsContextProbe(ApplicationContext applicationContext) {
        this.applicationContext = applicationContext;
    }

    @GetMapping("/host/devtools-context")
    public Map<String, String> contextIdentity() {
        ClassLoader classLoader = applicationContext.getClassLoader();
        return Map.of(
                "contextId", applicationContext.getId(),
                "contextIdentity", Integer.toHexString(System.identityHashCode(applicationContext)),
                "classLoaderClass", classLoader == null ? "unknown" : classLoader.getClass().getName(),
                "classLoaderIdentity", classLoader == null ? "unknown"
                        : Integer.toHexString(System.identityHashCode(classLoader)));
    }
}
