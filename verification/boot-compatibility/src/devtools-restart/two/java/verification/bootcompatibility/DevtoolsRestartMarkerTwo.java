package verification.bootcompatibility;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DevtoolsRestartMarkerTwo {
    @GetMapping("/host/restart-marker/two")
    public String marker() {
        return "restart-two";
    }
}
