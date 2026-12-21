#include "grpc.h"
#include "wire.h"
#include "service.grpc.pb.h"
#include "service_unary.grpc.pb.h"
#include <QFile>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <grpcpp/grpcpp.h>
#include <stdexcept>

namespace benchmark {
namespace {
namespace rpc = kohmar::transport::v1;
using namespace std::chrono;
std::string read(const char *name) {
  QFile file(name);
  if (!file.open(QFile::ReadOnly) || file.size() > 4194304)
    throw std::runtime_error("credential");
  return file.readAll().toStdString();
}
QString elapsed(Clock::time_point start) {
  return QString::number(duration_cast<nanoseconds>(Clock::now() - start).count());
}

void recordPath(QJsonObject &trace, const grpc::ClientContext &context, const std::string &endpoint,
                bool unixSocket) {
  const auto auth = context.auth_context();
  const auto peer = context.peer();
  if (!auth || !auth->IsPeerAuthenticated() || peer != endpoint)
    throw std::runtime_error("credential");
  trace.insert("peer", QString::fromStdString(peer));
  trace.insert("http", "HTTP/2");
  const auto &headers = context.GetServerInitialMetadata();
  const auto collect = [&](const char *key) {
    const auto header = "x-benchmark-" + QByteArray(key).replace('_', '-');
    auto found = headers.find(grpc::string_ref(header.constData(), size_t(header.size())));
    if (found == headers.end())
      throw std::runtime_error("credential");
    auto value = QString::fromLatin1(found->second.data(), qsizetype(found->second.size()));
    trace.insert(key, header.endsWith("-port") || header == "x-benchmark-transport-id"
                          ? QJsonValue(value.toInt())
                          : QJsonValue(value));
  };
  for (auto key : {"cipher", "tls"})
    collect(key);
  if (trace.contains("channel"))
    collect("transport_id");
  if (unixSocket) {
    for (auto key : {"socket_family", "socket_path", "socket_driver"})
      collect(key);
  } else {
    for (auto key : {"client", "server", "client_port", "server_port"})
      collect(key);
  }
}

void recordReply(HttpResult &result, const rpc::Reply &response) {
  const auto raw = QByteArray::fromStdString(response.SerializeAsString());
  result.trace.insert("response_bytes", QString::number(raw.size()));
  auto doc = wire::decode(raw);
  result.trace.insert("decode_ns", elapsed(result.received));
  if (!doc.isEmpty())
    result.reply = std::move(doc);
}
} // namespace

struct Grpc::State {
  std::unique_ptr<rpc::Exchange::Stub> stub;
  std::unique_ptr<rpc::ExchangeUnary::Stub> unaryStub;
  std::shared_ptr<grpc::ChannelCredentials> credentials;
  grpc::ChannelArguments options;
  std::unique_ptr<grpc::ClientContext> context;
  std::unique_ptr<grpc::ClientReaderWriter<rpc::Request, rpc::Reply>> call;
  std::string endpoint;
  std::stop_token token;
  int session{};
  int channels{};
  bool unixSocket{};
  bool unary{};
  bool cold{};
  bool deadlineApplied{};
  bool deadline{};
  bool done{};

  HttpResult transfer(const rpc::Request &request, qsizetype size, Clock::time_point end) {
    const auto started = Clock::now();
    const bool reused = unaryStub && !cold;
    if (!reused) {
      unaryStub = rpc::ExchangeUnary::NewStub(grpc::CreateCustomChannel(endpoint, credentials, options));
      ++channels;
    }
    grpc::ClientContext operation;
    auto timeout = std::min(milliseconds(5000), ceil<milliseconds>(end - Clock::now()));
    if (deadline && !deadlineApplied && request.batch().events_size() != 0) {
      deadlineApplied = true;
      timeout = std::min(timeout, milliseconds(350));
    }
    operation.set_deadline(system_clock::now() + timeout);
    std::stop_callback cancel(token, [&] { operation.TryCancel(); });
    rpc::Reply response;
    const auto status = unaryStub->Transfer(&operation, request, &response);
    HttpResult result{{{"reused", reused},
                       {"request_bytes", QString::number(size)},
                       {"route", "/kohmar.transport.v1.ExchangeUnary/Transfer"},
                       {"media", wire::media},
                       {"compression", "off"},
                       {"library_retries", 0},
                       {"rpc_status", int(status.error_code())},
                       {"deadline_ms", int(timeout.count())},
                       {"channel", channels},
                       {"session", ++session},
                       {"response_ns", elapsed(started)}},
                      {},
                      Clock::now()};
    if (status.ok()) {
      recordPath(result.trace, operation, endpoint, false);
      if (!reused)
        result.trace.insert("setup_and_first_reply_ns", elapsed(started));
      recordReply(result, response);
    }
    if (cold)
      unaryStub.reset();
    return result;
  }

  void open(Clock::time_point end) {
    ++session;
    context = std::make_unique<grpc::ClientContext>();
    // Reserve time for half-closing the HTTP/2 stream after the measurement and drain window.
    auto timeout = ceil<milliseconds>(end - Clock::now()) + seconds(1);
    if (deadline && session == 1)
      timeout = std::min(timeout, milliseconds(1500));
    context->set_deadline(system_clock::now() + timeout);
    call = stub->Transfer(context.get());
    done = false;
  }

  grpc::Status finish() {
    auto status = call->Finish();
    call.reset();
    context.reset();
    return status;
  }
};

Grpc::Grpc(quint16 port, std::stop_token token) : state(std::make_unique<State>()) {
  state->token = token;
  auto plan = QJsonDocument::fromJson(QByteArray::fromStdString(read("plan.json"))).object();
  state->deadline = plan["test_fault"] == "deadline";
  state->unixSocket = plan["adapter"] == "T13";
  state->unary = plan["adapter"] == "T17";
  const auto variant =
      plan["manifest"].toObject()["request"].toObject()["variants"].toArray().first().toObject();
  state->cold = state->unary && variant["profile"] == "unary-cold";
  QString host = "127.0.0.1";
  if (QFile::exists("node.ip")) {
    host = QString::fromStdString(read("node.ip"));
    const QHostAddress address(host);
    if (address.protocol() != QAbstractSocket::IPv4Protocol || !address.isPrivateUse() ||
        address.toString() != host)
      throw std::runtime_error("credential");
  }
  grpc::SslCredentialsOptions credentials;
  credentials.pem_root_certs = read("ca.pem");
  credentials.pem_private_key = read("device.key");
  credentials.pem_cert_chain = read("device.pem");
  auto &options = state->options;
  options.SetInt(GRPC_ARG_ENABLE_RETRIES, 0);
  options.SetInt(GRPC_ARG_ENABLE_HTTP_PROXY, 0);
  options.SetMaxReceiveMessageSize(1048576);
  options.SetMaxSendMessageSize(1048576);
  if (state->cold)
    options.SetInt(GRPC_ARG_USE_LOCAL_SUBCHANNEL_POOL, 1);
  if (state->unixSocket) {
    if (port != 0 || QFile::exists("node.ip"))
      throw std::runtime_error("grpc_unix_placement");
    state->endpoint = "unix:../ipc.sock";
    // Both local profiles verify the same lab IP SAN, independently of the address family.
    options.SetSslTargetNameOverride("127.0.0.1");
  } else {
    state->endpoint = "ipv4:" + host.toStdString() + ":" + std::to_string(port);
  }
  state->credentials = grpc::SslCredentials(credentials);
  if (!state->unary)
    state->stub =
        rpc::Exchange::NewStub(grpc::CreateCustomChannel(state->endpoint, state->credentials, options));
}

Grpc::~Grpc() {
  if (state->call) {
    state->context->TryCancel();
    state->finish();
  }
}

HttpResult Grpc::post(const QByteArray &body, Clock::time_point end, bool last) {
  const auto started = Clock::now();
  auto &s = *state;
  rpc::Request request;
  if (!request.ParseFromArray(body.constData(), int(body.size())))
    throw std::runtime_error("input");
  if (s.unary)
    return s.transfer(request, body.size(), end);
  const bool reused = bool(s.call);
  HttpResult result{{{"reused", reused},
                     {"request_bytes", QString::number(body.size())},
                     {"route", wire::route},
                     {"media", wire::media},
                     {"compression", "off"},
                     {"half_closed", last},
                     {"library_retries", 0}},
                    {},
                    {}};
  auto &trace = result.trace;
  if (!reused)
    s.open(end);
  trace.insert("session", s.session);
  rpc::Reply response;
  bool received = false;
  {
    std::stop_callback cancel(s.token, [&] { s.context->TryCancel(); });
    if (s.call->Write(request)) {
      if (last)
        s.done = s.call->WritesDone();
      received = s.call->Read(&response);
    }
  }
  result.received = Clock::now();
  trace.insert("response_ns", elapsed(started));
  if (!received) {
    const auto status = s.finish();
    trace.insert("rpc_status", int(status.error_code()));
    return result;
  }
  recordPath(trace, *s.context, s.endpoint, s.unixSocket);
  if (!reused)
    trace.insert("setup_and_first_reply_ns", elapsed(started));
  recordReply(result, response);
  if (last) {
    auto status = s.finish();
    trace.insert("rpc_status", int(status.error_code()));
    s.done = s.done && status.ok();
  }
  return result;
}

bool Grpc::closeStream() {
  if (state->unary) {
    state->unaryStub.reset();
    return state->session > 0;
  }
  if (!state->call)
    return state->done;
  if (!state->call->WritesDone())
    return false;
  return state->finish().ok();
}
} // namespace benchmark
