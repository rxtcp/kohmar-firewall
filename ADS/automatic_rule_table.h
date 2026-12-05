#ifndef ADS_AUTOMATIC_RULE_TABLE_H
#define ADS_AUTOMATIC_RULE_TABLE_H

#include "../Policy/application/automatic_rules.h"

class QTableWidget;

void bindAutomaticRuleTable(AutomaticRules &rules, QTableWidget &table, AutomaticRules::Origin origin);

#endif
