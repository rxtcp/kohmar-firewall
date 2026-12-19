package org.kohmar.web.experiment.infrastructure.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.domain.ExperimentId;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study;
import org.kohmar.web.experiment.domain.Study.Artifact;
import org.kohmar.web.experiment.domain.Study.AttemptId;
import org.kohmar.web.experiment.domain.Study.FileId;
import org.kohmar.web.experiment.domain.Study.Phase;
import org.kohmar.web.experiment.domain.Study.Plan;
import org.kohmar.web.experiment.domain.Study.Preview;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.domain.Study.Status;
import org.kohmar.web.experiment.domain.Study.Work;
import org.kohmar.web.experiment.domain.StudyQuota;
import org.kohmar.web.experiment.domain.StudyStore;
import org.kohmar.web.shared.domain.ValuedEnum;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
class JdbcStudyStore implements StudyStore {
    private final StudyRepository repository;
    private final JdbcTemplate db;

    JdbcStudyStore(StudyRepository repository, JdbcTemplate db) {
        this.repository = repository;
        this.db = db;
    }

    private static JobKey key(ResultSet row, int index) throws SQLException {
        return new JobKey(row.getString("owner"), new ExperimentId(row.getObject("id", UUID.class)));
    }

    @Override public void lock() { repository.lockQuota(); }

    @Override public Study require(JobKey key) {
        var row = repository.findStudy(key.owner(), key.id().value()).orElseThrow(Rejected::missing);
        return new Study(key, ValuedEnum.fromValue(Status.class, row.status()).orElseThrow(), row.version(),
                row.request(), row.planHash(), row.reservedBytes());
    }

    @Override public Optional<JobKey> replay(String owner, UUID token, String fingerprint) {
        return db.query("SELECT owner,study_id AS id,fingerprint FROM interaction_command WHERE owner=? AND token=?",
                (r, i) -> {
                    if (!fingerprint.equals(r.getString("fingerprint"))) throw new Rejected("conflict", "key");
                    return key(r, i);
                }, owner, token).stream().findFirst();
    }

    @Override public void remember(JobKey key, UUID token, String fingerprint) {
        repository.recordCommand(key.owner(), token, fingerprint, key.id().value());
    }

    @Override public StudyQuota usage(@Nullable String owner) {
        return Objects.requireNonNull(db.queryForObject("""
                SELECT count(*), count(*) FILTER(WHERE s.status IN ('queued','running','pausing','cancelling')),
                    coalesce(sum((SELECT count(*) FROM interaction_run r JOIN interaction_attempt a ON a.run_id=r.id
                        WHERE r.study_id=s.id AND a.phase='queued')),0), coalesce(sum(reserved_bytes),0)
                FROM interaction_study s WHERE CAST(? AS text) IS NULL OR owner=?
                """, (r, i) -> new StudyQuota(r.getInt(1), r.getInt(2), r.getInt(3), r.getLong(4)), owner, owner));
    }

    private void event(JobKey key, @Nullable UUID attempt, @Nullable String phase, @Nullable String reason) {
        db.update("""
                INSERT INTO interaction_change(study_id,revision,status,attempt_id,phase,reason)
                SELECT id,revision,status,?,?,? FROM interaction_study WHERE id=?
                """, attempt, phase, reason, key.id().value());
    }

    @Override public void draft(JobKey key, Preview preview, boolean create) {
        if (create) repository.create(key.id().value(), key.owner(), preview.request(), preview.hash());
        else if (repository.revise(key.id().value(), key.owner(), preview.request(), preview.hash()) != 1)
            throw new Rejected("conflict", "version");
        event(key, null, null, null);
    }

    @Override public void freeze(JobKey key, Plan plan, long bytes) {
        UUID id = key.id().value();
        repository.storeManifest(id, plan.manifest());
        db.update("INSERT INTO interaction_variant VALUES (?,?,CAST(? AS json))",
                id, plan.runs().getFirst().variant(), plan.settings());
        db.batchUpdate("INSERT INTO interaction_run VALUES (?,?,?,?,?)",
                plan.runs().stream().map(r -> new Object[]{r.run().value(), id, r.variant(), r.repeat(), r.repeat()}).toList());
        db.batchUpdate("INSERT INTO interaction_attempt(id,run_id,attempt_no,phase) VALUES (?,?,1,'queued')",
                plan.runs().stream().map(r -> new Object[]{r.attempt().value(), r.run().value()}).toList());
        db.update("UPDATE interaction_study SET reserved_bytes=? WHERE id=?", bytes, id);
    }

    @Override public void transition(Study study, Status status, @Nullable String reason) {
        var id = study.key().id().value();
        study.status().to(status);
        if (status.terminal()) {
            db.update("""
                    UPDATE interaction_study SET
                      summary=(SELECT json_build_object('runs',count(*),'accepted',count(*) FILTER(WHERE a.selected),
                        'acknowledged',coalesce(sum(CAST(a.metrics->'report'->>'acknowledged' AS bigint))
                          FILTER(WHERE a.selected),0)::text)
                        FROM interaction_run r JOIN interaction_attempt a ON a.run_id=r.id WHERE r.study_id=s.id),
                      reserved_bytes=(SELECT coalesce(sum(f.size_bytes),0) FROM interaction_file f
                        JOIN interaction_attempt a ON a.id=f.attempt_id JOIN interaction_run r ON r.id=a.run_id
                        WHERE r.study_id=s.id),expires_at=clock_timestamp()+interval '30 days'
                    FROM (SELECT CAST(? AS uuid) AS id) s WHERE interaction_study.id=s.id
                    """, id);
        }
        db.update("""
                UPDATE interaction_study SET status=?,reason=?,revision=revision+1,updated_at=clock_timestamp()
                WHERE id=?
                """, status.value(), reason, id);
        event(study.key(), null, null, reason);
    }

    @Override public void cancelWaiting(JobKey key) {
        Phase.QUEUED.to(Phase.CANCELLED);
        db.update("""
                UPDATE interaction_attempt SET phase='cancelled',last_phase='queued',finished_at=clock_timestamp(),
                    reason='not_started' WHERE phase='queued' AND run_id IN (SELECT id FROM interaction_run WHERE study_id=?)
                """, key.id().value());
    }

    @Override public boolean hasDependents(JobKey key) {
        return count("SELECT count(*) FROM interaction_plan WHERE parent_id=?", key.id().value()) != 0;
    }

    private long count(String sql, UUID id) {
        return Objects.requireNonNull(db.queryForObject(sql, Long.class, id));
    }

    @Override public void deleting(JobKey key) {
        db.update("UPDATE interaction_study SET deleting=true WHERE id=?", key.id().value());
    }

    @Override public void delete(JobKey key) {
        db.update("DELETE FROM interaction_study WHERE id=? AND owner=? AND deleting", key.id().value(), key.owner());
    }

    @Override public List<JobKey> expired() {
        return db.query("""
                SELECT owner,id FROM interaction_study s WHERE deleting OR (expires_at<clock_timestamp()
                AND status IN ('draft','complete','failed','cancelled','interrupted')
                AND NOT EXISTS (SELECT 1 FROM interaction_plan WHERE parent_id=s.id)) ORDER BY id LIMIT 32
                """, JdbcStudyStore::key);
    }

    @Override public Optional<JobKey> next() {
        return db.query("""
                SELECT owner,id FROM interaction_study WHERE status IN ('running','queued') AND NOT deleting
                ORDER BY (status='running') DESC,created_at,id LIMIT 1
                """, JdbcStudyStore::key).stream().findFirst();
    }

    @Override public Optional<Work> lease() {
        return db.query("""
                SELECT s.owner,s.id,a.id AS attempt,p.manifest,r.ordinal,l.generation,a.phase
                FROM interaction_lease l JOIN interaction_attempt a ON a.id=l.attempt_id
                JOIN interaction_run r ON r.id=a.run_id JOIN interaction_study s ON s.id=r.study_id
                JOIN interaction_plan p ON p.study_id=s.id WHERE l.stand='local-test'
                """, (r, i) -> new Work(key(r, i), new AttemptId(r.getObject("attempt", UUID.class)),
                r.getString("manifest"),r.getInt("ordinal"),r.getLong("generation"),
                ValuedEnum.fromValue(Phase.class, r.getString("phase")).orElseThrow())).stream().findFirst();
    }

    @Override public Work claim(JobKey key) {
        db.update("UPDATE interaction_stand SET generation=generation+1 WHERE stand='local-test'");
        db.update("""
                INSERT INTO interaction_lease(stand,attempt_id,generation,expires_at)
                SELECT s.stand,a.id,s.generation,clock_timestamp()+interval '120 seconds'
                FROM interaction_stand s CROSS JOIN interaction_run r JOIN interaction_attempt a ON a.run_id=r.id
                WHERE s.stand='local-test' AND r.study_id=? AND a.phase='queued' ORDER BY r.ordinal,a.attempt_no LIMIT 1
                """, key.id().value());
        var work = lease().orElseThrow();
        progress(work, Phase.PREPARING);
        return lease().orElseThrow();
    }

    @Override public void progress(Work work, Phase phase) {
        work.phase().to(phase);
        db.update("UPDATE interaction_attempt SET phase=?,started_at=coalesce(started_at,clock_timestamp()) WHERE id=?",
                phase.value(), work.attempt().value());
        changed(work, phase, null);
    }

    @Override public void counts(Work work, long acknowledged, long dropped) {
        int rows = db.update("""
                UPDATE interaction_attempt SET acknowledged=?, dropped=?
                WHERE id=? AND acknowledged<=? AND dropped<=? AND (acknowledged<>? OR dropped<>?)
                """, acknowledged, dropped, work.attempt().value(), acknowledged, dropped, acknowledged, dropped);
        if (rows == 1) changed(work, work.phase(), null);
    }

    private void changed(Work work, Phase phase, @Nullable String reason) {
        db.update("UPDATE interaction_study SET revision=revision+1,updated_at=clock_timestamp() WHERE id=?",
                work.key().id().value());
        event(work.key(), work.attempt().value(), phase.value(), reason);
    }

    @Override public void finish(Work work, Phase phase, @Nullable String summary, @Nullable String reason) {
        work.phase().to(phase);
        var id = work.attempt().value();
        String validity = phase == Phase.COMPLETE ? "valid" : phase == Phase.FAILED ? "invalid" : "incomplete";
        db.update("""
                UPDATE interaction_attempt SET last_phase=phase,phase=?,reason=?,metrics=CAST(? AS json),
                    finished_at=clock_timestamp(),validity=?,selected=? WHERE id=?
                """, phase.value(), reason, summary, validity, phase == Phase.COMPLETE, id);
        db.update("UPDATE interaction_file SET state='published' WHERE attempt_id=? AND state='intent'", id);
        db.update("DELETE FROM interaction_lease WHERE attempt_id=? AND generation=?", id, work.generation());
        changed(work, phase, reason);
    }

    @Override public boolean allAccepted(JobKey key) {
        return count("""
                SELECT count(*) FROM interaction_run r WHERE study_id=?
                AND NOT EXISTS (SELECT 1 FROM interaction_attempt a WHERE a.run_id=r.id AND selected)
                """, key.id().value()) == 0;
    }

    @Override public long indexedBytes(JobKey key) {
        return count("""
                SELECT coalesce(sum(f.size_bytes),0) FROM interaction_file f
                JOIN interaction_attempt a ON a.id=f.attempt_id JOIN interaction_run r ON r.id=a.run_id
                WHERE r.study_id=?
                """, key.id().value());
    }

    @Override public void intent(Work work, List<Artifact> files) {
        db.batchUpdate("""
                INSERT INTO interaction_file(id,attempt_id,name,size_bytes,sha256,state)
                VALUES (?,?,?,?,?,'intent') ON CONFLICT(attempt_id,name) DO NOTHING
                """, files.stream().map(f -> new Object[]{f.id().value(), work.attempt().value(), f.name(),
                f.size(), f.sha256()}).toList());
    }

    private static Artifact file(ResultSet r, int index) throws SQLException {
        return new Artifact(new FileId(r.getObject("id", UUID.class)),new AttemptId(r.getObject("attempt_id", UUID.class)),
                r.getString("name"), r.getLong("size_bytes"), r.getString("sha256"), r.getString("state"));
    }

    @Override public List<Artifact> files(AttemptId attempt) {
        return db.query("SELECT * FROM interaction_file WHERE attempt_id=? ORDER BY name", JdbcStudyStore::file, attempt.value());
    }

    @Override public List<Artifact> registered() {
        return db.query("SELECT * FROM interaction_file WHERE state='published' ORDER BY attempt_id,name", JdbcStudyStore::file);
    }

    @Override public void damaged(Artifact file, String reason) {
        db.update("UPDATE interaction_file SET state=? WHERE id=?", reason, file.id().value());
        db.update("""
                UPDATE interaction_study SET integrity=?, revision=revision+1 WHERE id IN
                (SELECT r.study_id FROM interaction_run r JOIN interaction_attempt a ON a.run_id=r.id WHERE a.id=?)
                """, reason, file.attempt().value());
    }

    @Override public Artifact download(JobKey key, FileId file) {
        return db.query("""
                SELECT f.* FROM interaction_file f JOIN interaction_attempt a ON a.id=f.attempt_id
                JOIN interaction_run r ON r.id=a.run_id JOIN interaction_study s ON s.id=r.study_id
                WHERE s.owner=? AND s.id=? AND f.id=? AND NOT s.deleting AND f.state='published'
                """, JdbcStudyStore::file, key.owner(), key.id().value(), file.value()).stream()
                .findFirst().orElseThrow(Rejected::missing);
    }

    @Override public List<AttemptId> attempts(JobKey key) {
        return db.query("""
                SELECT a.id FROM interaction_attempt a JOIN interaction_run r ON r.id=a.run_id
                JOIN interaction_study s ON s.id=r.study_id WHERE s.id=? AND s.owner=? ORDER BY r.ordinal,a.attempt_no
                """, (r, i) -> new AttemptId(r.getObject(1, UUID.class)), key.id().value(), key.owner());
    }
}
