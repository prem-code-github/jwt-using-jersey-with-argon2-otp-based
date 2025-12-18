package cloud.devyard.config;

import jakarta.persistence.*;

@Entity
@Table(name = "system_config")
public class SystemConfigEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "config_key", unique = true, nullable = false)
    private String key;

    @Column(name = "config_value", nullable = false, length = 500)
    private String value;

    public SystemConfigEntity() {}

    public Long getId() { return id; }
    public String getKey() { return key; }
    public String getValue() { return value; }
}
