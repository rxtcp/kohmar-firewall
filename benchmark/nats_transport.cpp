#include "nats_transport.h"

#include "wire.h"
#include <QCryptographicHash>
#include <algorithm>
#include <cstring>
#include <nats/nats.h>
#include <stdexcept>

namespace benchmark {
namespace {
using namespace std::chrono;
using Connection = std::unique_ptr<natsConnection, decltype(&natsConnection_Destroy)>;
using Subscription = std::unique_ptr<natsSubscription, decltype(&natsSubscription_Destroy)>;
using Context = std::unique_ptr<jsCtx, decltype(&jsCtx_Destroy)>;
using Message = std::unique_ptr<natsMsg, decltype(&natsMsg_Destroy)>;
constexpr auto correlationHeader = "Snapshot";
constexpr auto requestStream = "REQUESTS";
constexpr auto responseStream = "RESPONSES";
constexpr int bodyLimit = 1024 * 1024;

void checked(natsStatus status) {
  if (status != NATS_OK)
    throw std::runtime_error(natsStatus_GetText(status));
}

QString digest(QByteArrayView bytes) {
  return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

QString elapsed(Clock::time_point from) {
  return QString::number(duration_cast<nanoseconds>(Clock::now() - from).count());
}

int64_t remaining(Clock::time_point deadline) {
  return std::max<int64_t>(1, ceil<milliseconds>(deadline - Clock::now()).count());
}
} // namespace

bool natsAvailable() { return std::strcmp(nats_GetVersion(), NATS_VERSION_STRING) == 0; }

struct NatsTransport::State {
  State(quint16 port, std::stop_token stop, QByteArray name, bool jetstream)
      : stop(stop), request(name + ".request"), response(name + ".response"), jetstream(jetstream) {
    natsOptions *rawOptions = nullptr;
    checked(natsOptions_Create(&rawOptions));
    const std::unique_ptr<natsOptions, decltype(&natsOptions_Destroy)> options(rawOptions,
                                                                               natsOptions_Destroy);
    const auto url = "tls://localhost:" + QByteArray::number(port);
    checked(natsOptions_SetURL(options.get(), url.constData()));
    checked(natsOptions_SetSecure(options.get(), true));
    checked(natsOptions_TLSHandshakeFirst(options.get()));
    checked(natsOptions_SetExpectedHostname(options.get(), "localhost"));
    checked(natsOptions_LoadCATrustedCertificates(options.get(), "ca.pem"));
    checked(natsOptions_LoadCertificatesChain(options.get(), "cpp.pem", "cpp.key"));
    checked(natsOptions_SetTimeout(options.get(), 4000));
    checked(natsOptions_SetMaxReconnect(options.get(), 20));
    checked(natsOptions_SetReconnectWait(options.get(), 100));
    checked(natsOptions_SetReconnectBufSize(options.get(), 0));
    natsConnection *raw = nullptr;
    checked(natsConnection_Connect(&raw, options.get()));
    connection.reset(raw);

    natsSubscription *sub = nullptr;
    if (jetstream) {
      jsCtx *js = nullptr;
      jsOptions config;
      checked(jsOptions_Init(&config));
      config.Wait = 4000;
      checked(natsConnection_JetStream(&js, connection.get(), &config));
      context.reset(js);
      jsSubOptions consumer;
      checked(jsSubOptions_Init(&consumer));
      consumer.Stream = responseStream;
      consumer.Consumer = "CPP";
      checked(
          js_PullSubscribe(&sub, context.get(), response.constData(), "CPP", nullptr, &consumer, nullptr));
    } else {
      checked(natsConnection_SubscribeSync(&sub, connection.get(), response.constData()));
    }
    subscription.reset(sub);
    checked(natsSubscription_SetPendingLimits(subscription.get(), 512, 64 * 1024 * 1024));
    checked(natsConnection_FlushTimeout(connection.get(), 4000));
  }

  bool active(Clock::time_point end) const { return !stop.stop_requested() && Clock::now() < end; }

  bool publish(const QByteArray &id, const QByteArray &body, Clock::time_point end, QJsonObject &trace) {
    natsMsg *raw = nullptr;
    if (natsMsg_Create(&raw, request.constData(), nullptr, body.constData(), int(body.size())) != NATS_OK)
      return false;
    Message message(raw, natsMsg_Destroy);
    if (natsMsgHeader_Set(raw, correlationHeader, id.constData()) != NATS_OK)
      return false;
    const auto begin = Clock::now();
    if (jetstream) {
      jsPubOptions opts;
      checked(jsPubOptions_Init(&opts));
      opts.MaxWait = remaining(end);
      opts.MsgId = id.constData();
      opts.ExpectStream = requestStream;
      jsPubAck *ack = nullptr;
      trace.insert("request_publish_ns", elapsed(begin));
      if (js_PublishMsg(&ack, context.get(), raw, &opts, nullptr) != NATS_OK)
        return false;
      const std::unique_ptr<jsPubAck, decltype(&jsPubAck_Destroy)> confirmed(ack, jsPubAck_Destroy);
      trace.insert("request_broker_ack_ns", elapsed(begin));
      trace.insert("request_stream_sequence", QString::number(ack->Sequence));
      trace.insert("request_duplicate_publish", ack->Duplicate);
    } else {
      if (natsConnection_PublishMsg(connection.get(), raw) != NATS_OK)
        return false;
      trace.insert("request_publish_ns", elapsed(begin));
      if (natsConnection_FlushTimeout(connection.get(), remaining(end)) != NATS_OK)
        return false;
      trace.insert("request_flush_ns", elapsed(begin));
    }
    trace.insert("published", true);
    trace.insert("request_sha256", digest(body));
    return true;
  }

  Message next(Clock::time_point end) {
    natsMsg *raw = nullptr;
    const auto timeout = std::min<int64_t>(remaining(end), 150);
    if (!jetstream) {
      natsSubscription_NextMsg(&raw, subscription.get(), timeout);
    } else {
      natsMsgList list{};
      if (natsSubscription_Fetch(&list, subscription.get(), 1, timeout, nullptr) == NATS_OK &&
          list.Count == 1) {
        raw = list.Msgs[0];
        list.Msgs[0] = nullptr;
      }
      natsMsgList_Destroy(&list);
    }
    return {raw, natsMsg_Destroy};
  }

  std::optional<QJsonObject> receive(const QByteArray &id, Clock::time_point end, QJsonObject &trace) {
    while (active(end)) {
      const auto message = next(end);
      if (!message)
        continue;
      const char *marker = nullptr;
      const auto size = natsMsg_GetDataLength(message.get());
      if (size < 2 || size > bodyLimit ||
          natsMsgHeader_Get(message.get(), correlationHeader, &marker) != NATS_OK || marker == nullptr ||
          QByteArrayView(marker) != id)
        return {};
      const auto body = QByteArray::fromRawData(natsMsg_GetData(message.get()), size);
      const auto reply = wire::decode(body);
      if (reply.isEmpty())
        return {};
      if (jetstream) {
        jsMsgMetaData *data = nullptr;
        if (natsMsg_GetMetaData(&data, message.get()) != NATS_OK)
          return {};
        const std::unique_ptr<jsMsgMetaData, decltype(&jsMsgMetaData_Destroy)> metadata(
            data, jsMsgMetaData_Destroy);
        jsOptions options;
        checked(jsOptions_Init(&options));
        options.Wait = remaining(end);
        const auto began = Clock::now();
        if (natsMsg_AckSync(message.get(), &options, nullptr) != NATS_OK)
          return {};
        trace.insert("response_stream_sequence", QString::number(data->Sequence.Stream));
        trace.insert("response_delivery_count", QString::number(data->NumDelivered));
        trace.insert("response_consumer_ack_ns", elapsed(began));
      }
      trace.insert("response_bytes", QString::number(size));
      trace.insert("response_sha256", digest(body));
      return reply;
    }
    return {};
  }

  std::stop_token stop;
  QByteArray request, response;
  bool jetstream;
  Connection connection{nullptr, natsConnection_Destroy};
  Context context{nullptr, jsCtx_Destroy};
  Subscription subscription{nullptr, natsSubscription_Destroy};
};

NatsTransport::NatsTransport(quint16 port, std::stop_token stop, const QJsonObject &identity, bool jetstream)
    : state(std::make_unique<State>(port, stop,
                                    "kohmar." + identity["study_id"].toString().toLatin1() + '.' +
                                        identity["attempt_id"].toString().toLatin1() + '.' +
                                        QByteArray::number(identity["generation"].toInt()),
                                    jetstream)) {}

NatsTransport::~NatsTransport() = default;

HttpResult NatsTransport::post(const QByteArray &body, Clock::time_point end, int snapshot) {
  auto &s = *state;
  const auto start = Clock::now();
  const auto deadline = std::min(start + seconds(5), end);
  const auto id = QByteArray::number(snapshot);
  QJsonObject trace{{"protocol", "nats"},
                    {"security", "mtls13"},
                    {"jetstream", s.jetstream},
                    {"request_subject", QString::fromLatin1(s.request)},
                    {"response_subject", QString::fromLatin1(s.response)},
                    {"request_bytes", QString::number(body.size())}};
  auto reply = s.active(deadline) && s.publish(id, body, deadline, trace) ? s.receive(id, deadline, trace)
                                                                          : std::nullopt;
  if (!reply)
    trace.insert("reason", s.stop.stop_requested() ? "cancelled" : "nats_exchange");
  trace.insert("response_ns", elapsed(start));
  return {trace, reply, Clock::now()};
}

bool NatsTransport::closeStream() {
  natsSubscription_Unsubscribe(state->subscription.get());
  const auto result = natsConnection_FlushTimeout(state->connection.get(), 500);
  natsConnection_Close(state->connection.get());
  return result == NATS_OK;
}
} // namespace benchmark
