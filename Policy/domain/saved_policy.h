#ifndef POLICY_SAVED_POLICY_H
#define POLICY_SAVED_POLICY_H

#include <cstdint>
#include <optional>
#include <vector>

namespace policy {

enum class SavedRuleChange { Add, Edit, Remove, Reorder };

struct RuleId {
  int value = 0;
  bool operator==(const RuleId &) const = default;
  bool operator<(RuleId other) const { return value < other.value; }
};

struct RulePriority {
  int value = 0;
  bool operator==(const RulePriority &) const = default;
  static RulePriority effective(RulePriority priority, RuleId id);
};

enum class Direction : unsigned { Input = 1, Output = 2 };
enum class Protocol : unsigned { Any = 0, Tcp = 1, Udp = 2, Icmp = 3 };
enum class Verdict : unsigned { Drop = 0, Accept = 1 };
enum class PublicationResult { Applied, Rejected, Pending };

enum class PublicationStage { Storage, Encode, Send, Acknowledge, Readback, Restore };
enum class PublicationReason {
  StorageUnavailable,
  StorageBusy,
  InvalidSnapshot,
  TransportUnavailable,
  KernelRejected,
  UnconfirmedSnapshot,
  OwnerChanged,
  DeadlineExceeded,
  ConcurrentChange
};

struct PublicationIssue {
  PublicationStage stage;
  PublicationReason reason;
  int systemError = 0;
};

struct PublicationReport {
  PublicationResult status;
  std::optional<PublicationIssue> issue = std::nullopt;
};

struct RuleMatch {
  Direction direction;
  std::optional<std::uint32_t> source;
  std::optional<std::uint32_t> destination;
  std::optional<std::uint16_t> sourcePort;
  std::optional<std::uint16_t> destinationPort;
  Protocol protocol;
  Verdict verdict;
  unsigned sourcePrefix = 32;
  unsigned destinationPrefix = 32;
  bool enabled = true;

  bool valid() const;
  bool covers(const RuleMatch &other) const;
  bool operator==(const RuleMatch &other) const = default;
};

struct SavedRule {
  RuleId id;
  RulePriority priority;
  RuleMatch match;
};

class SavedPolicy {
public:
  static constexpr int ruleLimit = 1024;
  static std::optional<SavedPolicy> order(std::vector<SavedRule> rules);
  const std::vector<SavedRule> &rules() const { return orderedRules; }

private:
  explicit SavedPolicy(std::vector<SavedRule> rules);

  std::vector<SavedRule> orderedRules;
};

struct AppliedRule {
  RuleId id;
  RuleMatch match;
  std::uint64_t packetsMatched;
};

// Kernel order is authoritative. Priorities are part of the desired policy in SQLite.
using AppliedPolicy = std::vector<AppliedRule>;

struct FilterState {
  bool configured;
  bool enabled;
  bool policyReady;
  bool hooksActive;
};

struct PolicyObservation {
  std::optional<FilterState> state;
  std::optional<AppliedPolicy> saved;
};

} // namespace policy

#endif
