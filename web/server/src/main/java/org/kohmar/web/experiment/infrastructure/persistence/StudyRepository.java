package org.kohmar.web.experiment.infrastructure.persistence;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.annotation.Id;
import org.springframework.data.jdbc.repository.query.Modifying;
import org.springframework.data.jdbc.repository.query.Query;
import org.springframework.data.relational.core.mapping.Table;
import org.springframework.data.repository.Repository;

interface StudyRepository extends Repository<StudyRepository.Row, UUID> {
    @Table("interaction_study")
    record Row(@Id UUID id, String owner, String status, long version, String request, String planHash, long reservedBytes) {}

    @Query("SELECT generation FROM interaction_stand WHERE stand='local-test' FOR UPDATE")
    long lockQuota();

    @Query("""
            SELECT id,owner,status,version,CAST(request AS text) AS request,plan_hash,reserved_bytes
            FROM interaction_study WHERE owner=:owner AND id=:id AND NOT deleting
            """)
    Optional<Row> findStudy(String owner, UUID id);

    @Modifying
    @Query("""
            INSERT INTO interaction_study(id,owner,status,stand,request,plan_hash)
            VALUES (:id,:owner,'draft','local-test',CAST(:request AS json),:hash)
            """)
    void create(UUID id, String owner, String request, String hash);

    @Modifying
    @Query("""
            UPDATE interaction_study SET request=CAST(:request AS json),plan_hash=:hash,
                version=version+1,revision=revision+1,updated_at=clock_timestamp()
            WHERE owner=:owner AND id=:id AND status='draft'
            """)
    int revise(UUID id, String owner, String request, String hash);

    @Modifying
    @Query("INSERT INTO interaction_command(owner,token,fingerprint,study_id) VALUES (:owner,:token,:fingerprint,:id)")
    void recordCommand(String owner, UUID token, String fingerprint, UUID id);

    @Modifying
    @Query("INSERT INTO interaction_plan(study_id,manifest,proof) VALUES (:id,CAST(:manifest AS json),CAST(:proof AS json))")
    void storeManifest(UUID id, String manifest, String proof);
}
