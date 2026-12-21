package verification.bootcompatibility;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

@Component
class Java21PrincipalCallSite {
    boolean matchesCurrentPrincipal(Authentication authentication, String requiredAuthority) {
        Object principal = authentication.getPrincipal();
        String name = authentication.getName();
        boolean granted = authentication.getAuthorities().stream()
                .anyMatch(authority -> requiredAuthority.equals(authority.getAuthority()));
        Authentication current = SecurityContextHolder.getContext().getAuthentication();
        return current != null && current.getPrincipal().equals(principal)
                && name.equals(current.getName()) && granted;
    }
}
