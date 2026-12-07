#ifndef ADS_AUTOMATIC_RULE_TABLE_H
#define ADS_AUTOMATIC_RULE_TABLE_H

#include "../../../Policy/application/automatic_policy.h"

class QTableWidget;

void bindAutomaticRuleTable(AutomaticPolicy &rules, QTableWidget &table, AutomaticPolicy::Origin origin);

#endif
