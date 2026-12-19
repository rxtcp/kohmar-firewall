package org.kohmar.web.experiment.infrastructure.persistence;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.annotation.Id;
import org.springframework.data.jdbc.repository.query.Modifying;
import org.springframework.data.jdbc.repository.query.Query;
import org.springframework.data.relational.core.mapping.Table;
import org.springframework.data.repository.Repository;

interface ExperimentRepository extends Repository<ExperimentRepository.Job, UUID> {
    @Table("experiment_job")
    record Job(@Id UUID jobId, String owner, Instant createdAt, String document) {}

    @Query("""
            SELECT CAST(document AS text) FROM experiment_job WHERE owner = :owner
            ORDER BY created_at DESC, job_id DESC
            """)
    List<String> listJobs(String owner);

    @Query("SELECT count(*) FROM experiment_job WHERE owner = :owner")
    long countJobs(String owner);

    @Query("SELECT CAST(document AS text) FROM experiment_job WHERE owner = :owner AND job_id = :id")
    Optional<String> findJob(String owner, UUID id);

    @Query("SELECT CAST(document AS text) FROM experiment_job WHERE owner = :owner AND job_id = :id FOR UPDATE")
    Optional<String> lockJob(String owner, UUID id);

    @Modifying
    @Query("""
            INSERT INTO experiment_job (owner, job_id, created_at, document)
            VALUES (:owner, :id, :created, CAST(:document AS json)) ON CONFLICT (owner, job_id) DO NOTHING
            """)
    int insertJob(String owner, UUID id, Instant created, String document);

    @Modifying
    @Query("UPDATE experiment_job SET document = CAST(:document AS json) WHERE owner = :owner AND job_id = :id")
    int updateJob(String owner, UUID id, String document);

    @Modifying
    @Query("DELETE FROM experiment_job WHERE owner = :owner AND job_id = :id")
    int deleteJob(String owner, UUID id);

    @Modifying
    @Query("""
            UPDATE experiment_job SET document = CAST(CAST(document AS jsonb) || jsonb_build_object(
                'status', 'interrupted', 'detail', 'Server stopped before saving the result', 'updated_at', CAST(:updated AS text)
            ) AS json) WHERE document ->> 'status' IN ('queued', 'running', 'cancelling')
            """)
    int interruptActiveJobs(String updated);
}
