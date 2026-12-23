package verification.bootcompatibility;

import java.util.Map;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseBody;

@Controller
public class HostController {
    public static final String MARKER = "BOOT-COMPATIBILITY-HOST-READY";

    @GetMapping("/host/marker")
    @ResponseBody
    public Map<String, String> marker() {
        return Map.of("marker", MARKER);
    }

    @GetMapping("/host/view")
    public String view(Model model) {
        model.addAttribute("marker", MARKER);
        return "marker";
    }

    @GetMapping("/host/secure")
    @ResponseBody
    public Map<String, String> secure() {
        return Map.of("marker", "BOOT-COMPATIBILITY-HOST-SECURE");
    }
}
