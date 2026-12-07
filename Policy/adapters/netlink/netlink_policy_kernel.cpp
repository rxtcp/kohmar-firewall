#include "netlink_policy_kernel.h"
#include "netlinkmanager.h"

namespace {
class NetlinkPolicy final : public PolicyKernel {
public:
  explicit NetlinkPolicy(NetLinkManager &link) : link(link) {}

  policy::PublicationReport publishSavedPolicy(const policy::SavedPolicy &saved) const override {
    return link.publishSavedPolicyWithStatus(saved);
  }
  policy::PublicationResult setFiltering(bool enabled) const override { return link.setFiltering(enabled); }
  policy::PolicyObservation inspectSavedPolicy() const override { return link.inspectSavedPolicy(); }
  std::optional<policy::AppliedPolicy> readAutomaticPolicy() const override {
    return link.readAutomaticPolicy();
  }
  policy::PublicationResult addAutomaticRule(const policy::AutomaticRule &rule) const override {
    return link.addAutomaticRule(rule);
  }
  policy::PublicationResult removeAutomaticRule(const policy::AutomaticRule &rule) const override {
    return link.removeAutomaticRule(rule);
  }
  bool clearAutomaticRules() const override { return link.clearAutomaticRules(); }

private:
  NetLinkManager &link;
};
} // namespace

std::shared_ptr<const PolicyKernel> bindPolicyKernel(NetLinkManager *link) {
  return link ? std::make_shared<NetlinkPolicy>(*link) : nullptr;
}
