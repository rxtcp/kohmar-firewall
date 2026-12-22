package org.kohmar.web.experiment.infrastructure.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import org.kohmar.web.experiment.application.StudyViews;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.kohmar.web.experiment.domain.Study.RunId;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
class JdbcStudyViews implements StudyViews {
    private static final String CARD = """
            SELECT json_build_object('id',s.id,'status',CASE WHEN s.integrity IS NULL THEN s.status ELSE 'failed' END,
              'version',s.version,'revision',s.revision,'plan_sha256',s.plan_hash,'request',s.request,
              'parent_id',o.parent_id,'relation',coalesce(o.relation,'root'),'proof',p.proof,
              'created_at',s.created_at,'updated_at',s.updated_at,'expires_at',s.expires_at,'summary',s.summary,
              'reason',coalesce(s.integrity,s.reason),'phase',a.phase,'started_at',a.started_at,'ordinal',r.ordinal,
              'total',(SELECT count(*) FROM interaction_run x WHERE x.study_id=s.id),
              'acknowledged',a.acknowledged::text,'dropped',a.dropped::text,
              'attempt_id',a.id,'accepted',(SELECT count(*) FROM interaction_run x JOIN interaction_attempt y
                 ON x.id=y.run_id WHERE x.study_id=s.id AND y.selected))::text
            FROM interaction_study s LEFT JOIN interaction_origin o ON o.study_id=s.id
            LEFT JOIN interaction_plan p ON p.study_id=s.id LEFT JOIN interaction_lease l ON s.stand=l.stand
            LEFT JOIN interaction_run r ON r.study_id=s.id
                AND r.id=(SELECT run_id FROM interaction_attempt WHERE id=l.attempt_id)
            LEFT JOIN interaction_attempt a ON a.run_id=r.id AND a.id=l.attempt_id WHERE NOT s.deleting AND s.owner=?
            """;
    private static final String RUNS = """
            SELECT json_build_object('id',r.id,'variant_id',r.variant_id,'ordinal',r.ordinal,
              'parameters',v.settings->'parameters','repeat_index',r.repeat_index,'attempts',(SELECT json_agg(json_build_object(
                'id',a.id,'number',a.attempt_no,'phase',a.phase,'last_phase',a.last_phase,'selected',a.selected,
                'validity',CASE WHEN EXISTS (SELECT 1 FROM interaction_file f WHERE f.attempt_id=a.id AND
                  f.state IN ('missing','corrupt')) THEN 'invalid' ELSE a.validity END,'reason',a.reason,
                'started_at',a.started_at,'finished_at',a.finished_at,'metrics',a.metrics,
                'files',(SELECT coalesce(json_agg(json_build_object('id',f.id,'name',f.name,'state',f.state,
                    'size_bytes',f.size_bytes::text,'sha256',f.sha256) ORDER BY f.name),'[]'::json)
                  FROM interaction_file f WHERE f.attempt_id=a.id AND f.state<>'intent'))
                ORDER BY a.attempt_no) FROM interaction_attempt a WHERE a.run_id=r.id))::text
            FROM interaction_study s JOIN interaction_run r ON r.study_id=s.id
            JOIN interaction_variant v ON v.study_id=r.study_id AND v.variant_id=r.variant_id
            WHERE NOT s.deleting AND s.owner=? AND s.id=?
            """;
    private static final String VARIANTS = """
            SELECT json_build_object('id',v.variant_id,'variant',v.settings#>'{parameters,variants,0}',
              'bytes',v.settings#>'{parameters,workload,payload_bytes,0}',
              'rate',v.settings#>'{parameters,workload,rate_per_second,0}',
              'devices',v.settings#>'{parameters,workload,devices,0}',
              'rate_basis',coalesce(v.settings#>>'{parameters,workload,rate_basis}','total'),
              'total',count(*),'accepted',count(a.id),
              'p99_ns',percentile_cont(0.5) WITHIN GROUP (ORDER BY (a.metrics#>>'{report,rtt,p99}')::double precision),
              'useful_rate',percentile_cont(0.5) WITHIN GROUP (ORDER BY (a.metrics#>>'{report,usefulRate}')::double precision)
            )::text
            FROM interaction_study s JOIN interaction_variant v ON v.study_id=s.id
            JOIN interaction_run r ON r.study_id=v.study_id AND r.variant_id=v.variant_id
            LEFT JOIN interaction_attempt a ON a.run_id=r.id AND a.selected AND a.validity='valid' AND a.phase='complete'
                AND NOT EXISTS (SELECT 1 FROM interaction_file f WHERE f.attempt_id=a.id AND f.state IN ('missing','corrupt'))
            WHERE NOT s.deleting AND s.owner=? AND s.id=?
                AND v.settings#>>'{parameters,level}'='transport'
                AND v.settings#>>'{parameters,placement}'<>'in_process'
            GROUP BY v.study_id,v.variant_id ORDER BY min(r.ordinal)
            """;
    private final JdbcTemplate db;

    JdbcStudyViews(JdbcTemplate db) { this.db = db; }

    private static String document(ResultSet row, int index) throws SQLException {
        return Objects.requireNonNull(row.getString(1));
    }

    @Override public long revision(JobKey key) {
        return db.query("SELECT revision FROM interaction_study WHERE owner=? AND id=? AND NOT deleting",
                (r, i) -> r.getLong(1), key.owner(), key.id().value()).stream().findFirst().orElseThrow(Rejected::missing);
    }

    @Override public String card(JobKey key) {
        return db.query(CARD + " AND s.id=?", JdbcStudyViews::document, key.owner(), key.id().value())
                .stream().findFirst().orElseThrow(Rejected::missing);
    }

    @Override public List<String> history(String owner, int offset, int limit) {
        return db.query(CARD + " ORDER BY s.created_at DESC,s.id DESC LIMIT ? OFFSET ?", JdbcStudyViews::document,
                owner, limit, offset);
    }

    @Override public List<String> runs(JobKey key, @Nullable String phase, @Nullable String variant, int offset, int limit) {
        revision(key);
        return db.query(RUNS + """
                 AND (CAST(? AS text) IS NULL OR EXISTS (SELECT 1 FROM interaction_attempt t WHERE t.run_id=r.id AND t.phase=?))
                 AND (CAST(? AS text) IS NULL OR r.variant_id=?)
                 ORDER BY r.ordinal LIMIT ? OFFSET ?
                """, JdbcStudyViews::document, key.owner(), key.id().value(), phase, phase, variant, variant, limit, offset);
    }

    @Override public List<String> variants(JobKey key) {
        revision(key);
        return db.query(VARIANTS, JdbcStudyViews::document, key.owner(), key.id().value());
    }

    @Override public String run(JobKey key, RunId run) {
        return db.query(RUNS + " AND r.id=?", JdbcStudyViews::document, key.owner(), key.id().value(), run.value())
                .stream().findFirst().orElseThrow(Rejected::missing);
    }
}
