package cloud.devyard.prem.auth;

import cloud.devyard.config.SystemConfigDao;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.mail.*;
import jakarta.mail.internet.*;

import java.util.Properties;

@ApplicationScoped
public class EmailService {

    @Inject
    private SystemConfigDao config;

    public void sendVerificationEmail(String toEmail, String token, String otp) {
        try {
            String host  = config.get("SMTP_HOST");
            String port  = config.get("SMTP_PORT");
            String user  = config.get("SMTP_USER");
            String pass  = config.get("SMTP_PASS");
            String from  = config.get("SMTP_FROM");

            if (host == null || user == null || pass == null) {
                throw new IllegalStateException("SMTP config missing in DB");
            }

            Properties props = new Properties();
            props.put("mail.smtp.auth", "true");
            props.put("mail.smtp.starttls.enable", "true");
            props.put("mail.smtp.host", host);
            props.put("mail.smtp.port", port);
            props.put("mail.smtp.ssl.trust", host);

            Session session = Session.getInstance(props, new Authenticator() {
                @Override
                protected PasswordAuthentication getPasswordAuthentication() {
                    return new PasswordAuthentication(user, pass);
                }
            });

            String link = "https://prem.devyard.cloud/api/auth/verify-email?token=" + token;

            MimeMessage message = new MimeMessage(session);
            message.setFrom(new InternetAddress(from));
            message.addRecipient(Message.RecipientType.TO, new InternetAddress(toEmail));
            message.setSubject("Verify Your Email Address");

            String html = """
                <!DOCTYPE html>
                <html>
                <head>
                    <meta charset="UTF-8">
                    <style>
                        body {
                            font-family: Arial, sans-serif;
                            background-color: #f4f6f8;
                            margin: 0;
                            padding: 0;
                        }
                        .email-container {
                            max-width: 600px;
                            margin: 30px auto;
                            background: #ffffff;
                            padding: 25px;
                            border-radius: 10px;
                            box-shadow: 0 3px 8px rgba(0, 0, 0, 0.08);
                        }
                        h2 {
                            margin-top: 0;
                            color: #333333;
                        }
                        p {
                            line-height: 1.6;
                            color: #555555;
                            font-size: 15px;
                        }
                        .otp-code {
                            font-size: 32px;
                            font-weight: bold;
                            letter-spacing: 4px;
                            color: #2d89ef;
                            text-align: center;
                            margin: 25px 0;
                        }
                        .footer {
                            font-size: 12px;
                            color: #888888;
                            text-align: center;
                            margin-top: 30px;
                        }
                    </style>
                </head>
                <body>
                    <div class="email-container">
                        <h2>Hello there,</h2>
                
                        <p>We received a request to verify your email address. Use the one-time password (OTP) below to complete your verification:</p>
                
                        <div class="otp-code">%s</div>
                        
                        <p>
                          Or you can click the link:
                          <a href="%s">%s</a>
                        </p>
                          
                        <p>
                            This OTP is valid for the next <strong>5 minutes</strong>.  
                            For your security, please do not share this code with anyone.
                        </p>
                
                        <p>
                            If you did not request this verification, you can safely ignore this email.  
                            If you believe your account is compromised, please contact our support team immediately.
                        </p>
                
                        <p>Thank you</p>
                
                        <div class="footer">
                            &copy; %s %s. All rights reserved.
                        </div>
                    </div>
                </body>
                </html>
            """.formatted(otp, link, link, "Prem", 2025 );

            message.setContent(html, "text/html; charset=utf-8");

            Transport.send(message);
            System.out.println("Email sent to " + toEmail);

        } catch (Exception e) {
            e.printStackTrace();
            throw new RuntimeException("Email sending failed: " + e.getMessage(), e);
        }
    }
}
