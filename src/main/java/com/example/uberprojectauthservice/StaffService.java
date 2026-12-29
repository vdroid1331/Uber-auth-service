package com.example.uberprojectauthservice;

import com.example.contracts.AccountStatusChanged;
import com.example.contracts.App;
import com.example.kafkasupport.AuditLog;
import com.example.kafkasupport.Outbox;
import com.example.websupport.Caller;
import com.example.websupport.TableQuery;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Accounts of the staff, and what each role may do.
 * Nobody can use this to get more rights: not for themselves, and not by giving others a permission they do not have.
 */
@Service
public class StaffService {

    public record StaffView(Long id, String email, List<String> roles, boolean suspended, boolean secondFactor, Instant createdAt, Instant lastSeenAt) {
    }

    /** @param fixed its permissions cannot be changed */
    public record RoleView(String name, List<String> permissions, boolean fixed) {
    }

    public record RolesView(List<RoleView> roles, List<String> permissions) {
    }

    private record StaffRow(Long id, String email, String roles, String status, boolean totpEnabled, Instant createdAt, Instant lastSeenAt) {
    }

    private static final String SUPER_ADMIN = "SUPER_ADMIN";
    private static final Set<String> USER_ROLES = Set.of("RIDER", "DRIVER");
    private static final String SELECT = """
            select a.id, a.email, group_concat(r.role order by r.role) as roles, a.status, a.totp_enabled, a.created_at,
                   (select max(s.last_used_at) from user_session s where s.user_id = a.id) as last_seen_at
            from user_account a join user_role r on r.user_id = a.id
            where r.role not in ('RIDER', 'DRIVER') and (? is null or a.id = ?) group by a.id order by a.email""";

    private final JdbcClient db;
    private final UserAccountRepository accounts;
    private final PasswordEncoder passwordEncoder;
    private final OneTimeTokens oneTimeTokens;
    private final AccessTokens accessTokens;
    private final Sessions sessions;
    private final Messages messages;
    private final Outbox outbox;
    private final AuditLog audit;

    StaffService(JdbcClient db, UserAccountRepository accounts, PasswordEncoder passwordEncoder, OneTimeTokens oneTimeTokens, AccessTokens accessTokens,
                 Sessions sessions, Messages messages, Outbox outbox, AuditLog audit) {
        this.db = db;
        this.accounts = accounts;
        this.passwordEncoder = passwordEncoder;
        this.oneTimeTokens = oneTimeTokens;
        this.accessTokens = accessTokens;
        this.sessions = sessions;
        this.messages = messages;
        this.outbox = outbox;
        this.audit = audit;
    }

    @Transactional(readOnly = true)
    public List<StaffView> staff() {
        return read(null);
    }

    private List<StaffView> read(Long id) {
        return db.sql(SELECT).params(id, id).query(TableQuery.rows(StaffRow.class)).list().stream()
                .map(row -> new StaffView(row.id(), row.email(), List.of(row.roles().split(",")), row.status().equals("SUSPENDED"), row.totpEnabled(), row.createdAt(), row.lastSeenAt()))
                .toList();
    }

    @Transactional(readOnly = true)
    public RolesView roles() {
        List<String> names = db.sql("select name from role where name not in (:users) order by name").param("users", USER_ROLES).query(String.class).list();
        return new RolesView(names.stream().map(name -> new RoleView(name, accessTokens.permissions(List.of(name)), name.equals(SUPER_ADMIN))).toList(), allPermissions());
    }

    private List<String> allPermissions() {
        return db.sql("select name from permission order by name").query(String.class).list();
    }

    /** Creates the account and sends a link to choose a password. The second factor is set up at the first sign-in. */
    @Transactional
    public StaffView invite(Long actorId, Requests.Invite request) {
        checkRoles(actorId, request.roles());
        UserAccount account = new UserAccount();
        account.setEmail(AccountService.normalise(request.email()));
        account.setPasswordHash(passwordEncoder.encode(Secrets.token()));
        account.getRoles().addAll(request.roles());
        try {
            accounts.saveAndFlush(account);
        } catch (DataIntegrityViolationException ex) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "This email address already has an account.");
        }
        audit.entry(actorId, "staff.invite", "staff:" + account.getId()).change("roles", null, sorted(request.roles())).save();
        messages.invite(account.getEmail(), oneTimeTokens.createLink(account.getId(), OneTimeTokens.Purpose.RESET_PASSWORD, Duration.ofDays(3)));
        return read(account.getId()).getFirst();
    }

    /** Counts from the next time the person's token is renewed, so within 15 minutes. */
    @Transactional
    public StaffView setRoles(Long actorId, Long id, Set<String> roles) {
        UserAccount account = colleague(actorId, id);
        if (roles.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "Everyone needs at least one role. Suspend the account instead.");
        }
        Set<String> before = Set.copyOf(account.getRoles());
        Set<String> changed = new HashSet<>(before);
        changed.addAll(roles);
        changed.removeIf(role -> before.contains(role) && roles.contains(role));
        checkRoles(actorId, changed);
        if (before.contains(SUPER_ADMIN) && !roles.contains(SUPER_ADMIN)) {
            keepOneSuperAdmin(id);
        }
        account.getRoles().retainAll(roles);
        account.getRoles().addAll(roles);
        accounts.flush();
        audit.entry(actorId, "staff.roles", "staff:" + id).change("roles", sorted(before), sorted(roles)).save();
        return read(id).getFirst();
    }

    @Transactional
    public StaffView suspend(Long actorId, Long id, Requests.Suspension request) {
        UserAccount account = colleague(actorId, id);
        checkRoles(actorId, account.getRoles());
        if (request.suspended() && account.getRoles().contains(SUPER_ADMIN)) {
            keepOneSuperAdmin(id);
        }
        setStatus(actorId, account, "staff", request);
        return read(id).getFirst();
    }

    @Transactional
    public RoleView setPermissions(Long actorId, String role, Set<String> permissions) {
        if (role.equals(SUPER_ADMIN)) {
            throw forbidden("A super admin can always do everything.");
        }
        if (accounts.findById(actorId).orElseThrow().getRoles().contains(role)) {
            throw forbidden("You cannot change a role you have yourself.");
        }
        // Locked, so that the log shows what two people at the same time really changed
        if (USER_ROLES.contains(role) || db.sql("select name from role where name = ? for update").param(role).query(String.class).optional().isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        if (!allPermissions().containsAll(permissions)) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "There is no such permission.");
        }
        List<String> before = accessTokens.permissions(List.of(role));
        Set<String> changed = new HashSet<>(before);
        changed.addAll(permissions);
        changed.removeIf(permission -> before.contains(permission) && permissions.contains(permission));
        checkPermissions(actorId, changed);
        db.sql("delete from role_permission where role = ?").param(role).update();
        permissions.forEach(permission -> db.sql("insert into role_permission (role, permission) values (?, ?)").params(role, permission).update());
        audit.entry(actorId, "role.permissions", "role:" + role).change("permissions", before, sorted(permissions)).save();
        return new RoleView(role, sorted(permissions), false);
    }

    /** Stops or restores a rider or driver. Their sessions end, and the event stops what they could still do with an open token. */
    @Transactional
    public void suspendUser(Caller caller, Long id, Requests.Suspension request) {
        UserAccount account = accounts.findById(id).filter(a -> !Collections.disjoint(a.getRoles(), USER_ROLES))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        App app = account.getRoles().contains("DRIVER") ? App.DRIVER : App.RIDER;
        if (!caller.has(app == App.DRIVER ? "driver:approve" : "rider:manage")) {
            throw forbidden("You cannot do this.");
        }
        if (setStatus(caller.id(), account, app.id(), request)) {
            outbox.add(AccountStatusChanged.of(id, app, request.suspended()));
        }
    }

    private boolean setStatus(Long actorId, UserAccount account, String kind, Requests.Suspension request) {
        UserAccount.Status status = request.suspended() ? UserAccount.Status.SUSPENDED : UserAccount.Status.ACTIVE;
        if (account.getStatus() == status) {
            return false;
        }
        audit.entry(actorId, kind + ".status", kind + ":" + account.getId()).change("status", account.getStatus(), status).note(request.reason()).save();
        account.setStatus(status);
        accounts.flush();
        if (request.suspended()) {
            sessions.endAll(account.getId());
        }
        return true;
    }

    private UserAccount colleague(Long actorId, Long id) {
        if (id.equals(actorId)) {
            throw forbidden("You cannot change your own account.");
        }
        return accounts.findById(id).filter(account -> Collections.disjoint(account.getRoles(), USER_ROLES))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    private void checkRoles(Long actorId, Set<String> roles) {
        List<String> known = db.sql("select name from role").query(String.class).list();
        if (!known.containsAll(roles) || !Collections.disjoint(roles, USER_ROLES)) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "There is no such role.");
        }
        checkPermissions(actorId, accessTokens.permissions(List.copyOf(roles)));
        // Its permissions alone are not enough: it also gets every permission that is added later
        if (roles.contains(SUPER_ADMIN) && !accounts.findById(actorId).orElseThrow().getRoles().contains(SUPER_ADMIN)) {
            throw forbidden("Only a super admin can do this.");
        }
    }

    /** What the person may do now, not what their token says. */
    private void checkPermissions(Long actorId, Collection<String> permissions) {
        UserAccount actor = accounts.findById(actorId).filter(UserAccount::isActive).orElseThrow(() -> forbidden("You cannot do this."));
        if (!accessTokens.permissions(actor.rolesFor(App.ADMIN)).containsAll(permissions)) {
            throw forbidden("You cannot give or take a permission that you do not have yourself.");
        }
    }

    /** Locks them all, so that two people cannot remove each other at the same moment. */
    private void keepOneSuperAdmin(Long leaving) {
        List<Long> others = db.sql("""
                select a.id from user_account a join user_role r on r.user_id = a.id
                where r.role = 'SUPER_ADMIN' and a.status = 'ACTIVE' order by a.id for update""").query(Long.class).list();
        if (others.stream().allMatch(leaving::equals)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "This is the last super admin.");
        }
    }

    private static List<String> sorted(Collection<String> values) {
        return values.stream().sorted().toList();
    }

    private static ResponseStatusException forbidden(String message) {
        return new ResponseStatusException(HttpStatus.FORBIDDEN, message);
    }
}
