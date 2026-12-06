#ifndef ADS_DETECTOR_REGISTRY_H
#define ADS_DETECTOR_REGISTRY_H

#include "../domain/detection_input.h"

#include <algorithm>
#include <functional>
#include <type_traits>
#include <utility>
#include <vector>

class DetectorScorers {
public:
  static constexpr int maximumFeedbackBytes = 64 * 1024;

  // Inputs are borrowed for the synchronous call made by the packet processor.
  using Tcp = std::function<std::optional<double>(const TcpSequence &)>;
  using Flow = std::function<std::optional<FlowScore>(const FlowFeatures &)>;
  using ExtensionTcp = std::function<std::optional<DetectorOutput>(const TcpSequence &)>;
  using ExtensionFlow = std::function<std::optional<DetectorOutput>(const FlowFeatures &)>;
  using FeedbackWriter = std::function<std::optional<QString>(const QByteArray &)>;

  struct Additional {
    DetectorId id;
    std::variant<ExtensionTcp, ExtensionFlow> scorer;
    DetectorPolicy policy{};
    FeedbackWriter writeFeedback{};
  };

  DetectorScorers() = default;
  DetectorScorers(Tcp tcp, Flow flow) : tcp(std::move(tcp)), flow(std::move(flow)) {}

  bool registerDetector(Additional detector) {
    if (detector.id == DetectorId{} || detector.id == DetectorId::Pst || detector.id == DetectorId::Som ||
        find(detector.id) || !std::visit([](const auto &scorer) { return bool(scorer); }, detector.scorer))
      return false;
    additional.push_back(std::move(detector));
    return true;
  }

  const Additional *find(DetectorId id) const {
    const auto entry = std::find_if(additional.begin(), additional.end(),
                                    [id](const Additional &detector) { return detector.id == id; });
    return entry == additional.end() ? nullptr : &*entry;
  }

  Tcp tcp;
  Flow flow;

  template <typename Input, typename Publish>
  void scoreAdditional(const Input &input, Publish publish) const {
    constexpr bool tcpInput = std::is_same_v<Input, TcpSequence>;
    constexpr auto source = tcpInput ? detection::ReactionSource::Tcp : detection::ReactionSource::Flow;
    using Scorer = std::conditional_t<tcpInput, ExtensionTcp, ExtensionFlow>;
    for (const auto &detector : additional) {
      const auto *score = std::get_if<Scorer>(&detector.scorer);
      if (score)
        if (auto result = (*score)(input)) {
          if (!detector.writeFeedback ||
              (result->feedback && result->feedback->size() > maximumFeedbackBytes))
            result->feedback.reset();
          publish(DetectorScore{detector.id, source, std::move(*result), detector.policy});
        }
    }
  }

private:
  std::vector<Additional> additional;
};

#endif
