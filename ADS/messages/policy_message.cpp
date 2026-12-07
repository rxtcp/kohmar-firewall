#include "policy_message.h"

#include "../../Policy/domain/saved_policy.h"

#include <QObject>

QString policyPublicationMessage(const policy::PublicationIssue &issue) {
  using Reason = policy::PublicationReason;
  switch (issue.reason) {
  case Reason::StorageUnavailable:
    return QObject::tr("The saved policy database could not be read or written.");
  case Reason::StorageBusy:
    return QObject::tr("The saved policy database is in use.");
  case Reason::InvalidSnapshot:
    return QObject::tr("The saved policy exceeds the kernel rule limit.");
  case Reason::TransportUnavailable:
    return QObject::tr("The Netlink transport is unavailable.");
  case Reason::KernelRejected:
    return QObject::tr("The kernel rejected the saved firewall policy.");
  case Reason::UnconfirmedSnapshot:
    return QObject::tr("The kernel did not confirm the requested policy snapshot.");
  case Reason::OwnerChanged:
    return QObject::tr("The kernel policy belongs to another connection.");
  case Reason::DeadlineExceeded:
    return QObject::tr("The Netlink exchange exceeded its time limit.");
  case Reason::ConcurrentChange:
    return QObject::tr("The saved policy changed while restoring it and requires synchronization.");
  }
  return {};
}
