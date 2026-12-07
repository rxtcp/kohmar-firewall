#ifndef ADS_POLICY_MESSAGE_H
#define ADS_POLICY_MESSAGE_H

#include <QString>

namespace policy {
struct PublicationIssue;
}

QString policyPublicationMessage(const policy::PublicationIssue &issue);

#endif
