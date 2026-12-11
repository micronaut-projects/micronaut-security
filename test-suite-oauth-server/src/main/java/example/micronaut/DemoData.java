package example.micronaut;

import example.micronaut.application.OauthApplicationEntity;
import example.micronaut.application.OauthApplicationRepository;
import example.micronaut.user.UserEntity;
import example.micronaut.user.UserRepository;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.ApplicationEventListener;
import io.micronaut.context.event.StartupEvent;
import io.micronaut.core.util.StringUtils;
import io.micronaut.security.password.PasswordEncoder;
import jakarta.inject.Singleton;

/**
 * Creates a user and an application so that the sample can be tried without registering anything. The credentials
 * are fixtures of the sample, documented in its README. They are not secrets.
 */
@Requires(property = "sample.demo-data.enabled", value = StringUtils.TRUE)
@Singleton
public class DemoData implements ApplicationEventListener<StartupEvent> {

    public static final String USERNAME = "sherlock";
    public static final String PASSWORD = "elementary";
    public static final String CLIENT_ID = "demo-client";
    public static final String CLIENT_SECRET = "demo-client-secret";
    public static final String REDIRECT_URI = "http://localhost:9090/callback";

    private final UserRepository userRepository;
    private final OauthApplicationRepository applicationRepository;
    private final PasswordEncoder passwordEncoder;

    DemoData(UserRepository userRepository, OauthApplicationRepository applicationRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.applicationRepository = applicationRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public void onApplicationEvent(StartupEvent event) {
        if (!userRepository.existsById(USERNAME)) {
            userRepository.save(new UserEntity(USERNAME, passwordEncoder.encode(PASSWORD)));
        }
        if (!applicationRepository.existsById(CLIENT_ID)) {
            applicationRepository.save(new OauthApplicationEntity(CLIENT_ID,
                Hashes.sha256(CLIENT_SECRET),
                USERNAME,
                "Demo application",
                null,
                "http://localhost:9090",
                "An application registered by the sample so that the authorization code flow can be tried out.",
                null,
                REDIRECT_URI));
        }
    }
}
