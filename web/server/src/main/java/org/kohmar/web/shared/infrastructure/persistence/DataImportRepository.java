package org.kohmar.web.shared.infrastructure.persistence;

import org.springframework.data.annotation.Id;
import org.springframework.data.jdbc.repository.query.Modifying;
import org.springframework.data.jdbc.repository.query.Query;
import org.springframework.data.relational.core.mapping.Table;
import org.springframework.data.repository.Repository;

interface DataImportRepository extends Repository<DataImportRepository.Entry, String>,
        org.kohmar.web.shared.application.ImportLedger {
    @Table("data_import")
    record Entry(@Id String importId) {}

    @Override
    @Modifying
    @Query("INSERT INTO data_import (import_id) VALUES (:id) ON CONFLICT (import_id) DO NOTHING")
    int startOnce(String id);
}
