@0x97e9fbd53a614c89;

using Cxx = import "/capnp/c++.capnp";
$Cxx.namespace("benchmark::capwire");
using Java = import "/capnp/java.capnp";
$Java.package("org.kohmar.agent.capwire");
$Java.outerClassname("Messages");

struct Envelope {
  schemaVersion @0 :UInt32;
  corpus @1 :Text;
  sourceId @2 :Text;
  streamId @3 :Text;
  sequence @4 :UInt64;
  correlationId @5 :Text;
  payloadBytes @6 :UInt32;
  actualBytes @7 :UInt32;
  contentSha256 @8 :Text;
  body @9 :List(Field);
}

struct Field {
  name @0 :Text;
  union {
    text @1 :Text;
    exactUnsigned @2 :UInt64;
    integer @3 :Int32;
    flag @4 :Bool;
    octets @5 :Data;
    weights @6 :List(Int32);
  }
}
