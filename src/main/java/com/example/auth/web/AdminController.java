package com.example.auth.web;

import com.example.auth.service.AdminService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/admin/users")
public class AdminController {

    private final AdminService adminService;

    public AdminController(AdminService adminService) {
        this.adminService = adminService;
    }

    @PostMapping("/{id}/lock")
    public ResponseEntity<Void> lockUser(
            @PathVariable UUID id,
            Authentication authentication,
            HttpServletRequest servletRequest) {
        Jwt jwt = (Jwt) authentication.getPrincipal();
        UUID adminUserId = jwt.getSubject() != null ? UUID.fromString(jwt.getSubject()) : null;
        String ipAddress = servletRequest.getRemoteAddr();
        String userAgent = servletRequest.getHeader("User-Agent");

        adminService.lockUser(adminUserId, id, ipAddress, userAgent);

        return ResponseEntity.status(HttpStatus.NO_CONTENT)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
    }

    @PostMapping("/{id}/unlock")
    public ResponseEntity<Void> unlockUser(
            @PathVariable UUID id,
            Authentication authentication,
            HttpServletRequest servletRequest) {
        Jwt jwt = (Jwt) authentication.getPrincipal();
        UUID adminUserId = jwt.getSubject() != null ? UUID.fromString(jwt.getSubject()) : null;
        String ipAddress = servletRequest.getRemoteAddr();
        String userAgent = servletRequest.getHeader("User-Agent");

        adminService.unlockUser(adminUserId, id, ipAddress, userAgent);

        return ResponseEntity.status(HttpStatus.NO_CONTENT)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
    }
}
