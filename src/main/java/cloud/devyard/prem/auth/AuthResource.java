package cloud.devyard.prem.auth;

import cloud.devyard.user.JpaUserService;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;

import java.util.Map;

@RequestScoped
@Path("/api/auth")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
public class AuthResource {

    @Inject
    OtpService otpService;

    @Inject
    EmailService emailService;

    @Inject
    JpaUserService jpaUserService;

    private final JwtService jwtService = new JwtService();

    @POST
    @Path("/signup")
    public Response signup(Map<String, String> dto) {
        String email = dto.get("email");
        String password = dto.get("password");
        if (email == null || password == null) {
            return Response.status(Response.Status.BAD_REQUEST).entity(Map.of("error", "missing fields")).build();
        }
        if (jpaUserService.exists(email)) {
            return Response.status(Response.Status.CONFLICT).entity(Map.of("error", "user exists")).build();
        }
        var user = jpaUserService.createPendingUser(email, password);
        String otp = otpService.createAndStoreOtp(email, 6, 300); // 5 minutes
        String token = otpService.createEmailVerificationToken(user.getId().toString(), 24 * 3600);
        emailService.sendVerificationEmail(email, token, otp);
        return Response.status(Response.Status.CREATED).entity(Map.of("message", "otp_sent")).build();
    }

    @POST
    @Path("/resend-verification")
    public Response resendVerification(Map<String, String> dto) {
        String email = dto.get("email");
        String password = dto.get("password");

        if (email == null || password == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "missing_fields"))
                    .build();
        }

        // First: find user by email
        var user = jpaUserService.validateCredentials(email, password);

        if (user == null) {
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(Map.of("error", "invalid_credentials"))
                    .build();
        }

        // Check if already verified
        if (user.isVerified()) {
            return Response.status(Response.Status.CONFLICT)
                    .entity(Map.of("error", "already_verified"))
                    .build();
        }

        // Generate & send OTP
        String otp = otpService.createAndStoreOtp(email, 6, 300); // 5 minutes
        String token = otpService.createEmailVerificationToken(user.getId().toString(), 24 * 3600);

        emailService.sendVerificationEmail(email, token, otp);

        return Response.status(Response.Status.CREATED)
                .entity(Map.of("message", "otp_sent"))
                .build();
    }

    @POST
    @Path("/verify-otp")
    public Response verifyOtp(Map<String, String> dto) {
        String email = dto.get("email");
        String otp = dto.get("otp");
        if (email == null || otp == null) {
            return Response.status(Response.Status.BAD_REQUEST).entity(Map.of("error", "missing fields")).build();
        }
        boolean ok = otpService.verifyOtp(email, otp, 5);
        if (!ok) {
            return Response.status(Response.Status.BAD_REQUEST).entity(Map.of("error", "invalid_or_expired")).build();
        }
        jpaUserService.markVerifiedByEmail(email);
        return Response.ok(Map.of("message", "verified")).build();
    }

    @GET
    @Path("/verify-email")
    public Response verifyEmail(@QueryParam("token") String token) {
        if (token == null) {
            return Response.status(Response.Status.BAD_REQUEST).entity("missing token").build();
        }
        var payload = otpService.consumeVerificationToken(token);
        if (payload == null) {
            return Response.status(Response.Status.BAD_REQUEST).entity("invalid or expired").build();
        }
        String userIdStr = (String) payload.get("userId");
        jpaUserService.markVerifiedById(Long.parseLong(userIdStr));
        return Response.ok(Map.of("message", "email_verified")).build();
    }

    @POST
    @Path("/login")
    public Response login(Map<String, String> dto) {
        String email = dto.get("email");
        String password = dto.get("password");
        if (email == null || password == null) {
            return Response.status(Response.Status.BAD_REQUEST).entity(Map.of("error", "missing")).build();
        }
        var user = jpaUserService.validateCredentials(email, password);
        if (user == null || !user.isVerified()) {
            return Response.status(Response.Status.UNAUTHORIZED).entity(Map.of("error", "invalid_credentials_or_not_verified")).build();
        }
        String access = jwtService.createAccessToken(user.getId().toString(), "user", 15);
        String refresh = jpaUserService.issueRefreshToken(user.getId(), 60L * 24L * 30L); // 30 days in minutes
        NewCookie accessCookie = new NewCookie.Builder("access")
                .value(access)
                .path("/")
                .maxAge(15 * 60)
                .httpOnly(true)
                .secure(true)
                .build();

        NewCookie refreshCookie = new NewCookie.Builder("refresh")
                .value(refresh)
                .path("/")
                .maxAge(60 * 60 * 24 * 30)
                .httpOnly(true)
                .secure(true)
                .build();

        return Response.ok(Map.of("message", "Login OK"))
                .cookie(accessCookie)
                .cookie(refreshCookie)
                .build();
//        return Response.ok(Map.of("access", access, "refresh", refresh)).build();
    }

    @POST
    @Path("/refresh")
    public Response refresh(Map<String, String> dto) {
        String raw = dto.get("refresh");
        if (raw == null) {
            return Response.status(Response.Status.BAD_REQUEST).entity(Map.of("error", "missing")).build();
        }
        var user = jpaUserService.validateRefreshToken(raw);
        if (user == null) {
            return Response.status(Response.Status.UNAUTHORIZED).entity(Map.of("error", "invalid_refresh")).build();
        }
        String newRefresh = jpaUserService.rotateRefreshToken(raw, 60L * 24L * 30L);
        String access = jwtService.createAccessToken(user.getId().toString(), "user", 15);
        return Response.ok(Map.of("access", access, "refresh", newRefresh)).build();
    }

    @POST
    @Path("/forgot-password")
    public Response forgotPassword(Map<String, String> dto) {
        String email = dto.get("email");

        if (email == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "missing_fields"))
                    .build();
        }

        var user = jpaUserService.getIdByMail(email);

        // Do NOT reveal if user exists (security best practice)
        if (user == null) {
            return Response.ok(Map.of("message", "reset_email_sent")).build();
        }

        // Optional: prevent spam (e.g. 1 request per minute)
//        if (otpService.lastResetOtpSentLessThan(email, 60)) {
//            return Response.status(Response.Status.TOO_MANY_REQUESTS)
//                .entity(Map.of("error", "try_again_later"))
//                .build();
//        }
        // Create OTP and token
        String otp = otpService.createAndStoreOtp(email, 6, 300); // 5 minutes
        String token = otpService.createEmailVerificationToken(user.getId().toString(), 24 * 3600);

        // Send reset email
        emailService.sendVerificationEmail(email, token, otp);

        return Response.ok(Map.of("message", "reset_email_sent")).build();
    }

    @POST
    @Path("/reset-password")
    public Response resetPassword(Map<String, String> dto) {
        String email = dto.get("email");
        String otp = dto.get("otp");
        String token = dto.get("token");
        String newPassword = dto.get("new_password");

        if (email == null || newPassword == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "missing_fields"))
                    .build();
        }

        var user = jpaUserService.getIdByMail(email);
        if (user == null) {
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(Map.of("error", "user doesn't exist"))
                    .build();
        }

        boolean valid = false;

        // Validate OTP if provided
        if (otp != null) {
            valid = otpService.verifyOtp(email, otp, 5);
        }

        // Validate token if provided
        if (!valid && token != null) {
            var validToken = otpService.consumeVerificationToken(token);
            if (validToken == null) {
                return Response.status(Response.Status.UNAUTHORIZED)
                        .entity(Map.of("error", "invalid_or_expired"))
                        .build();
            }
        }

        // Reset password
        jpaUserService.updatePassword(user.getEmail().toString(), newPassword);

        // Invalidate OTPs & tokens
//        otpService.invalidateAllResetTokens(email);
        return Response.ok(Map.of("message", "password_reset_successful")).build();
    }

    @POST
    @Path("/change-password")
    public Response changePassword(Map<String, String> dto) {
        String token = dto.get("token");
        String old_pass = dto.get("old_pass");
        String new_pass = dto.get("new_pass");

        if (token == null || old_pass == null || new_pass == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "missing_fields"))
                    .build();
        }
        jpaUserService.changePassword(token, old_pass, new_pass);
        
        return Response.ok(Map.of("message", "password_changed_successful")).build();
    }

}
