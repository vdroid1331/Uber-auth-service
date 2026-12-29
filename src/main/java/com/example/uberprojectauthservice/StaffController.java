package com.example.uberprojectauthservice;

import com.example.websupport.Caller;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/** For the admin app. */
@RestController
@RequestMapping("/api/v1/auth")
class StaffController {

    private final StaffService staff;

    StaffController(StaffService staff) {
        this.staff = staff;
    }

    /** The audit log needs the names too. */
    @GetMapping("/staff")
    @PreAuthorize("hasAuthority('staff:manage') or hasAuthority('audit:view')")
    List<StaffService.StaffView> staff() {
        return staff.staff();
    }

    @PostMapping("/staff")
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasAuthority('staff:manage')")
    StaffService.StaffView invite(Authentication authentication, @Valid @RequestBody Requests.Invite request) {
        return staff.invite(confirmed(authentication), request);
    }

    @PutMapping("/staff/{id}/roles")
    @PreAuthorize("hasAuthority('staff:manage')")
    StaffService.StaffView setRoles(Authentication authentication, @PathVariable Long id, @Valid @RequestBody Requests.Roles request) {
        return staff.setRoles(confirmed(authentication), id, request.roles());
    }

    @PutMapping("/staff/{id}/status")
    @PreAuthorize("hasAuthority('staff:manage')")
    StaffService.StaffView suspend(Authentication authentication, @PathVariable Long id, @Valid @RequestBody Requests.Suspension request) {
        return staff.suspend(confirmed(authentication), id, request);
    }

    @GetMapping("/roles")
    @PreAuthorize("hasAuthority('staff:manage')")
    StaffService.RolesView roles() {
        return staff.roles();
    }

    @PutMapping("/roles/{role}")
    @PreAuthorize("hasAuthority('staff:manage')")
    StaffService.RoleView setPermissions(Authentication authentication, @PathVariable String role, @Valid @RequestBody Requests.Permissions request) {
        return staff.setPermissions(confirmed(authentication), role, request.permissions());
    }

    /** Suspends or restores a rider or driver. */
    @PutMapping("/users/{id}/status")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @PreAuthorize("hasAuthority('rider:manage') or hasAuthority('driver:approve')")
    void suspendUser(Authentication authentication, @PathVariable Long id, @Valid @RequestBody Requests.Suspension request) {
        staff.suspendUser(Caller.of(authentication), id, request);
    }

    private static Long confirmed(Authentication authentication) {
        Caller caller = Caller.of(authentication);
        caller.requireSecondFactor();
        return caller.id();
    }
}
