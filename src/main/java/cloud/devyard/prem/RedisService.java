package cloud.devyard.prem;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import io.lettuce.core.RedisClient;
import io.lettuce.core.api.StatefulRedisConnection;
import io.lettuce.core.api.sync.RedisCommands;

@ApplicationScoped
public class RedisService {
    private RedisClient client;
    private StatefulRedisConnection<String, String> connection;
    private RedisCommands<String, String> sync;

    @PostConstruct
    public void init() {
        String uri = System.getenv("REDIS_URI");
        if (uri == null) uri = "redis://:MyStrongPass123@localhost:6379";
        client = RedisClient.create(uri);
        connection = client.connect();
        sync = connection.sync();
    }

    public RedisCommands<String, String> commands() { return sync; }

    @PreDestroy
    public void stop() {
        if (connection != null) connection.close();
        if (client != null) client.shutdown();
    }
}
