package org.kohmar.web.experiment.infrastructure.benchmark;

import com.google.protobuf.InvalidProtocolBufferException;
import io.grpc.Attributes;
import io.grpc.BindableService;
import io.grpc.Context;
import io.grpc.MethodDescriptor;
import io.grpc.ServerServiceDefinition;
import io.grpc.stub.ServerCalls;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import io.grpc.Contexts;
import io.grpc.ForwardingServerCall;
import io.grpc.Grpc;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.ServerTransportFilter;
import io.grpc.Status;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.netty.shaded.io.netty.channel.epoll.Epoll;
import io.grpc.netty.shaded.io.netty.channel.epoll.EpollEventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.epoll.EpollServerDomainSocketChannel;
import io.grpc.netty.shaded.io.netty.channel.unix.DomainSocketAddress;
import io.grpc.netty.shaded.io.netty.handler.ssl.ClientAuth;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContextBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslProvider;
import io.grpc.stub.ServerCallStreamObserver;
import io.grpc.stub.StreamObserver;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.security.cert.Certificate;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.TrustManagerFactory;
import org.jspecify.annotations.Nullable;
import org.kohmar.agent.proto.ExchangeGrpc;
import org.kohmar.agent.proto.ExchangeUnaryGrpc;
import org.kohmar.agent.proto.TransportFrames.Reply;
import org.kohmar.agent.proto.TransportFrames.Request;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** Authenticated HTTP/2 with explicit stream demand and bound unary concurrency. */
public final class GrpcServer implements RpcServer {
    private static final Context.Key<ObjectNode> META = Context.key("exchange");
    private static final Attributes.Key<Integer> TRANSPORT_ID = Attributes.Key.create("benchmark-transport");
    private @Nullable Server server;
    private @Nullable EpollEventLoopGroup unixLoops;

    private static final class Connections extends ServerTransportFilter {
        private final AtomicInteger next = new AtomicInteger();

        @Override public Attributes transportReady(Attributes attributes) {
            return attributes.toBuilder().set(TRANSPORT_ID, next.incrementAndGet()).build();
        }
    }

    private record Identity(Certificate client, boolean unixSocket, AtomicInteger sessions) implements ServerInterceptor {
        @Override public <I, O> ServerCall.Listener<I> interceptCall(ServerCall<I, O> call, Metadata headers,
                                                                   ServerCallHandler<I, O> next) {
            var tls = Objects.requireNonNull(call.getAttributes().get(Grpc.TRANSPORT_ATTR_SSL_SESSION));
            try {
                if (!client.equals(tls.getPeerCertificates()[0])) throw new IOException("identity");
            } catch (IOException denied) {
                call.close(Status.UNAUTHENTICATED, new Metadata());
                return new ServerCall.Listener<>() {};
            }
            var local = call.getAttributes().get(Grpc.TRANSPORT_ATTR_LOCAL_ADDR);
            var remote = call.getAttributes().get(Grpc.TRANSPORT_ATTR_REMOTE_ADDR);
            var info = JsonNodeFactory.instance.objectNode().put("tls", tls.getProtocol()).put("cipher", tls.getCipherSuite())
                    .put("route", "/" + call.getMethodDescriptor().getFullMethodName()).put("session", sessions.incrementAndGet())
                    .put("compression", "off").put("media", "application/grpc+proto").put("http", "HTTP/2");
            var transportId = call.getAttributes().get(TRANSPORT_ID);
            if (transportId != null) info.put("transport_id", transportId);
            String[] pathFields;
            if (unixSocket && local instanceof DomainSocketAddress path && remote instanceof DomainSocketAddress) {
                info.put("socket_family", "AF_UNIX").put("socket_path", path.path()).put("socket_driver", "netty-epoll");
                pathFields = new String[]{"socket_family", "socket_path", "socket_driver"};
            } else if (!unixSocket && local instanceof InetSocketAddress server && remote instanceof InetSocketAddress peer) {
                info.put("server", server.getAddress().getHostAddress()).put("client", peer.getAddress().getHostAddress())
                        .put("server_port", server.getPort()).put("client_port", peer.getPort());
                pathFields = new String[]{"client", "server", "server_port", "client_port"};
            } else {
                call.close(Status.UNAVAILABLE.withDescription("socket_family"), new Metadata());
                return new ServerCall.Listener<>() {};
            }
            var channel = new ForwardingServerCall.SimpleForwardingServerCall<I, O>(call) {
                private void header(Metadata response, String name) {
                    String field = "x-benchmark-" + name.replace('_', '-');
                    response.put(Metadata.Key.of(field, Metadata.ASCII_STRING_MARSHALLER), info.path(name).asText());
                }
                @Override public void sendHeaders(Metadata response) {
                    header(response, "tls");
                    header(response, "cipher");
                    if (info.has("transport_id")) header(response, "transport_id");
                    for (String name : pathFields) header(response, name);
                    super.sendHeaders(response);
                }
            };
            return Contexts.interceptCall(Context.current().withValue(META, info), channel, headers, next);
        }
    }

    // Buffer the bounded input once. Parsing inside onNext lets us return a specific status
    // for a truncated protobuf before the application handler can observe the message.
    private static final class RequestBytes implements MethodDescriptor.Marshaller<byte[]> {
        @Override public InputStream stream(byte[] input) { return new ByteArrayInputStream(input); }
        @Override public byte[] parse(InputStream input) {
            try {
                return input.readNBytes(1048577);
            } catch (IOException unreadable) {
                throw Status.INTERNAL.withCause(unreadable).asRuntimeException();
            }
        }
    }

    private static final class Exchange implements BindableService {
        private final PollServer handler;
        private final boolean unary;
        private volatile @Nullable Thread reading;

        Exchange(PollServer handler, boolean unary) {
            this.handler = handler;
            this.unary = unary;
        }

        @Override public ServerServiceDefinition bindService() {
            if (unary) {
                var rpc = ExchangeUnaryGrpc.getTransferMethod();
                var method = rpc.toBuilder(new RequestBytes(), rpc.getResponseMarshaller()).build();
                return ServerServiceDefinition.builder(ExchangeUnaryGrpc.SERVICE_NAME)
                        .addMethod(method, ServerCalls.asyncUnaryCall(this::once)).build();
            }
            var rpc = ExchangeGrpc.getTransferMethod();
            var method = rpc.toBuilder(new RequestBytes(), rpc.getResponseMarshaller()).build();
            return ServerServiceDefinition.builder(ExchangeGrpc.SERVICE_NAME)
                    .addMethod(method, ServerCalls.asyncBidiStreamingCall(this::transfer)).build();
        }

        private void once(byte[] request, StreamObserver<Reply> response) {
            var output = (ServerCallStreamObserver<Reply>) response;
            long admitted = System.nanoTime();
            var meta = META.get().deepCopy().put("command_wait_ms", 750).put("rpc_admitted_ns", Long.toString(admitted));
            try {
                synchronized (handler) {
                    if (output.isCancelled()) return;
                    reading = Thread.currentThread();
                    try {
                        meta.put("rpc_wait_ns", Long.toString(System.nanoTime() - admitted));
                        Request.parseFrom(request);
                        var answer = Reply.parseFrom(handler.streamMessage(request, meta));
                        if (output.isCancelled()) return;
                        output.onNext(answer);
                        output.onCompleted();
                        handler.record(meta.put("rpc_finished_ns", Long.toString(System.nanoTime())));
                    } finally {
                        reading = null;
                    }
                }
            } catch (InvalidProtocolBufferException malformed) {
                if (!output.isCancelled()) output.onError(Status.INTERNAL.asRuntimeException());
            } catch (IOException | IllegalArgumentException invalid) {
                if (!output.isCancelled()) output.onError(Status.ABORTED.asRuntimeException());
            }
        }

        private StreamObserver<byte[]> transfer(StreamObserver<Reply> response) {
            var output = (ServerCallStreamObserver<Reply>) response;
            var session = META.get();
            output.disableAutoRequest();
            output.request(1);
            return new StreamObserver<>() {
                private boolean ended;
                @Override public void onNext(byte[] request) {
                    if (ended || output.isCancelled()) return;
                    try {
                        synchronized (handler) {
                            if (output.isCancelled()) return;
                            reading = Thread.currentThread();
                            try {
                                var meta = session.deepCopy();
                                Request.parseFrom(request);
                                byte[] answer = handler.streamMessage(request, meta);
                                if (output.isCancelled()) return;
                                output.onNext(Reply.parseFrom(answer));
                                handler.record(meta);
                                handler.pauseReads(meta);
                            } finally {
                                reading = null;
                            }
                        }
                        if (!output.isCancelled()) output.request(1);
                    } catch (InvalidProtocolBufferException malformed) {
                        ended = true;
                        if (!output.isCancelled()) output.onError(Status.INTERNAL.asRuntimeException());
                    } catch (IOException | IllegalArgumentException invalid) {
                        ended = true;
                        if (!output.isCancelled()) output.onError(Status.ABORTED.asRuntimeException());
                    }
                }
                @Override public void onError(Throwable error) { ended = true; }
                @Override public void onCompleted() {
                    if (!ended && !output.isCancelled()) output.onCompleted();
                    ended = true;
                }
            };
        }
    }

    private @Nullable Exchange exchange;

    @Override public void probeUnix() throws IOException {
        if (!Epoll.isAvailable()) throw new IOException("grpc_uds_epoll_unavailable", Epoll.unavailabilityCause());
    }

    @Override public void start(PollServer handler, String address, boolean unixSocket, Certificate client, KeyManagerFactory keys,
                                TrustManagerFactory trust) throws IOException {
        var tls = GrpcSslContexts.configure(SslContextBuilder.forServer(keys), SslProvider.JDK)
                .trustManager(trust).clientAuth(ClientAuth.REQUIRE).build();
        boolean unary = handler.adapter().equals("T17");
        var service = new Exchange(handler, unary);
        exchange = service;
        var endpoint = unixSocket ? new DomainSocketAddress(UnixSocketServer.SOCKET.toString()) : new InetSocketAddress(address, 0);
        var builder = NettyServerBuilder.forAddress(endpoint).sslContext(tls).maxConcurrentCallsPerConnection(unary ? 4 : 1)
                .maxInboundMessageSize(1048576).flowControlWindow(65535)
                .intercept(new Identity(client, unixSocket, new AtomicInteger())).addService(service);
        if (unary) builder.addTransportFilter(new Connections());
        if (unixSocket) {
            probeUnix();
            UnixSocketServer.privateDirectory();
            var loops = new EpollEventLoopGroup(2);
            unixLoops = loops;
            builder.channelType(EpollServerDomainSocketChannel.class).bossEventLoopGroup(loops).workerEventLoopGroup(loops);
        }
        try {
            server = builder.build().start();
            if (unixSocket) UnixSocketServer.recordOwner();
        } catch (IOException | RuntimeException failure) {
            if (server != null) server.shutdownNow();
            if (unixLoops != null) unixLoops.shutdownGracefully(0, 3, TimeUnit.SECONDS);
            throw failure;
        }
    }

    @Override public int port() { return Objects.requireNonNull(server).getPort(); }

    @Override public void close() throws IOException {
        var active = Objects.requireNonNull(server);
        active.shutdownNow();
        var reader = Objects.requireNonNull(exchange).reading;
        if (reader != null) reader.interrupt();
        try {
            if (!active.awaitTermination(3, TimeUnit.SECONDS)) throw new IOException("rpc_stop");
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            throw new IOException(stopped);
        } finally {
            var loops = unixLoops;
            if (loops != null) loops.shutdownGracefully(0, 3, TimeUnit.SECONDS);
        }
    }
}
