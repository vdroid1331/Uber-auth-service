package com.example.uberprojectauthservice;

import com.example.contracts.App;
import jakarta.persistence.CollectionTable;
import jakarta.persistence.Column;
import jakarta.persistence.ElementCollection;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.DynamicUpdate;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Sign-in details only. The rest of the profile belongs to the entity service, under the same ID. */
@Entity
@Getter
@Setter
@DynamicUpdate
public class UserAccount {

    public enum Status {
        ACTIVE,
        SUSPENDED
    }

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    private String email;
    private String phoneNumber;
    private String passwordHash;
    @JdbcTypeCode(SqlTypes.VARCHAR)
    private Status status = Status.ACTIVE;
    private boolean emailVerified;
    private boolean phoneVerified;
    /** Encrypted. */
    private String totpSecret;
    private boolean totpEnabled;
    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "user_role", joinColumns = @JoinColumn(name = "user_id"))
    @Column(name = "role")
    private Set<String> roles = new HashSet<>();
    /** Of emails and text messages. */
    private String language = Languages.ENGLISH;
    @CreationTimestamp
    private Instant createdAt;

    public boolean isActive() {
        return status == Status.ACTIVE;
    }

    /** A token for one app only carries the roles that app needs. */
    public List<String> rolesFor(App app) {
        return roles.stream().filter(role -> switch (app) {
            case RIDER -> role.equals("RIDER");
            case DRIVER -> role.equals("DRIVER");
            case ADMIN -> !role.equals("RIDER") && !role.equals("DRIVER");
        }).sorted().toList();
    }
}
