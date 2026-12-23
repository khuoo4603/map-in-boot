package verification.bootcompatibility;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DevtoolsRestartMarkerOne {
    @GetMapping("/host/restart-marker/one")
    public String marker() {
        return "restart-one";
    }
}
