package cloud.devyard.prem.auth;

import cloud.devyard.prem.RedisService;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

@RequestScoped
public class OtpService {

    @Inject
    RedisService redis;

    private static final SecureRandom rnd = new SecureRandom();
    private static final ObjectMapper om = new ObjectMapper();

    public String generateNumericOtp(int length) {
        int max = (int) Math.pow(10, length);
        int min = (int) Math.pow(10, length - 1);
        int v = rnd.nextInt(max - min) + min;
        return String.format("%0" + length + "d", v);
    }

    private String hmac(String secret, String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(), "HmacSHA256"));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(value.getBytes()));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public String createAndStoreOtp(String destination, int length, int ttlSeconds) {
        String otp = generateNumericOtp(length);
        String secret = System.getenv("OTP_HMAC_KEY");
        if (secret == null) secret = "default-otp-key-please-change";
        String otpHash = hmac(secret, otp);

        Map<String, Object> meta = new HashMap<>();
        meta.put("hash", otpHash);
        meta.put("attempts", 0);
        meta.put("resendCount", 1);
        meta.put("createdAt", Instant.now().toString());

        try {
            String key = "otp:" + destination;
            String json = om.writeValueAsString(meta);
            redis.commands().setex(key, ttlSeconds, json);
        } catch (Exception ex) {
            throw new RuntimeException(ex);
        }
        return otp;
    }

    public boolean verifyOtp(String destination, String providedOtp, int maxAttempts) {
        try {
            String key = "otp:" + destination;
            String json = redis.commands().get(key);
            if (json == null) return false;

            Map<String, Object> map = om.readValue(json, new TypeReference<Map<String, Object>>() {});
            String storedHash = (String) map.get("hash");
            String secret = System.getenv("OTP_HMAC_KEY");
            if (secret == null) secret = "default-otp-key-please-change";
            String providedHash = hmac(secret, providedOtp);

            int attempts = ((Number) map.get("attempts")).intValue();
            if (attempts >= maxAttempts) {
                redis.commands().del(key);
                return false;
            }

            if (storedHash.equals(providedHash)) {
                redis.commands().del(key);
                return true;
            } else {
                map.put("attempts", attempts + 1);
                Long ttl = redis.commands().ttl(key);
                String newJson = om.writeValueAsString(map);
                if (ttl != null && ttl > 0) {
                    redis.commands().setex(key, ttl.intValue(), newJson);
                } else {
                    redis.commands().set(key, newJson);
                }
                return false;
            }
        } catch (Exception ex) {
            throw new RuntimeException(ex);
        }
    }

    public String createEmailVerificationToken(String userId, int ttlSeconds) {
        try {
            String tokenId = UUID.randomUUID().toString();
            String key = "verify_link:" + tokenId;
            Map<String, Object> payload = Map.of("userId", userId, "createdAt", Instant.now().toString());
            String json = om.writeValueAsString(payload);
            redis.commands().setex(key, ttlSeconds, json);
            return tokenId;
        } catch (Exception ex) {
            throw new RuntimeException(ex);
        }
    }

    public Map<String, Object> consumeVerificationToken(String token) {
        try {
            String key = "verify_link:" + token;
            String json = redis.commands().get(key);
            if (json == null) return null;
            redis.commands().del(key);
            return om.readValue(json, new TypeReference<Map<String, Object>>() {});
        } catch (Exception ex) {
            throw new RuntimeException(ex);
        }
    }
}
