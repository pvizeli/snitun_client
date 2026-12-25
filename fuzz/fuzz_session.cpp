// SPDX-License-Identifier: MPL-2.0
// Feeds a session with fuzzer-chosen server bytes, driver calls and time steps.
//
// The cipher is the identity, so the fuzzer reaches the frame parser instead of
// stopping at AES. The first input byte picks the protocol version and limits;
// the rest is a list of commands. Server bytes come in two kinds: raw, for the
// parser, and frames built from a few fuzzer-chosen fields, so that channels
// open and carry data within a short input. The target fails on any sanitizer report and
// on a broken promise of the session: a callback for a channel after its
// `on_close`, a second `on_close` or `on_end`, a callback after `on_end`, more
// open channels than allowed, a batch larger than its bound, or an owned
// buffer that is released twice or never.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <span>
#include <unordered_set>
#include <vector>

#include "snitun/session.hpp"

namespace {

using namespace std::chrono_literals;

void require(bool ok) {
  if (!ok) std::abort();
}

void* cipher_new(void*, bool, const std::byte*, const std::byte*) noexcept {
  static int cipher;
  return &cipher;
}
bool cipher_update(void*, void*, std::byte*, std::size_t) noexcept { return true; }
void cipher_free(void*, void*) noexcept {}
bool sha256(void*, const std::byte*, std::size_t, std::byte* out) noexcept {
  std::memset(out, 0x5A, 32);
  return true;
}
bool random_bytes(void*, std::byte* out, std::size_t size) noexcept {
  std::memset(out, 0x17, size);
  return true;
}

const snitun::Crypto identity{nullptr, cipher_new, cipher_update, cipher_free, sha256, random_bytes};

struct Input {
  const std::uint8_t* data;
  std::size_t size;

  bool empty() const { return size == 0; }
  std::uint8_t byte() {
    if (size == 0) return 0;
    --size;
    return *data++;
  }
  std::span<const std::uint8_t> take(std::size_t wanted) {
    const std::size_t count = wanted < size ? wanted : size;
    const std::span<const std::uint8_t> out{data, count};
    data += count;
    size -= count;
    return out;
  }
};

std::uint64_t key(snitun::ChannelId id) { return (static_cast<std::uint64_t>(id.generation) << 32) | id.index; }

struct Driver : snitun::SessionEvents {
  void on_established() override {
    require(!ended);
    require(!established);
    established = true;
  }
  bool on_channel(snitun::ChannelId id, const snitun::Address& remote) override {
    require(!ended);
    require(!remote.is_unspecified());
    const bool accept = (accept_mask & 7U) != 0;
    accept_mask = static_cast<std::uint8_t>((accept_mask >> 1) | (accept_mask << 7));
    if (accept) {
      require(open.insert(key(id)).second);
      channels.push_back(id);
      require(open.size() <= max_channels);
    }
    // The channel is usable inside the call, also when it is then refused:
    // a write here can report it as not writable before the refusal.
    offered = key(id);
    react(id);
    offered = 0;
    return accept;
  }
  void on_data(snitun::ChannelId id, std::span<const std::byte> data) override {
    require(!ended);
    require(open.contains(key(id)));
    require(!data.empty());
    react(id);
  }
  void on_writable(snitun::ChannelId id, bool) override {
    require(!ended);
    require(open.contains(key(id)) || key(id) == offered);
    react(id);
  }
  void on_close(snitun::ChannelId id, std::error_code) override {
    require(!ended);
    require(open.erase(key(id)) == 1);
  }
  void on_end(std::error_code ec) override {
    require(!ended);
    require(open.empty());
    require(static_cast<bool>(ec));
    ended = true;
  }

  /// What a callback does to the session, chosen by the fuzzer.
  void react(snitun::ChannelId id) {
    const std::uint8_t action = reaction;
    reaction = static_cast<std::uint8_t>((reaction >> 3) | (reaction << 5));
    switch (action & 7U) {
      case 1:
        session->write(id, std::as_bytes(std::span{payload}).first(100));
        break;
      case 2:
        session->want_data(id, false);
        break;
      case 3:
        session->close(id, 1s, now);
        break;
      case 4:
        session->abort(id);
        break;
      case 5:
        session->stop();
        break;
      default:
        break;
    }
  }

  snitun::Session* session = nullptr;
  snitun::TimePoint now = snitun::TimePoint{} + 1h;
  std::unordered_set<std::uint64_t> open;
  std::vector<snitun::ChannelId> channels;
  std::vector<char> payload = std::vector<char>(70'000, 'p');
  std::size_t max_channels = 0;
  std::uint8_t accept_mask = 0xFF;
  std::uint8_t reaction = 0;
  bool established = false;
  std::uint64_t offered = 0;  // the channel inside on_channel; no handle has key 0
  bool ended = false;
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  Input in{data, size};
  const std::uint8_t setup = in.byte();

  snitun::SessionConfig config;
  config.max_channels = 1 + ((setup >> 2) & 7U);
  if ((setup & 0x20U) != 0) {
    // Small budgets, so that the limits are within reach of a short input.
    config.budgets.channel_output_high = 4096;
    config.budgets.channel_output_low = 1024;
    config.budgets.channel_output_limit = 16384;
    config.budgets.output_high = 32768;
    config.budgets.output_low = 8192;
    config.budgets.channel_input_limit = 8192;
    config.budgets.input_limit = 16384;
  }

  std::vector<std::byte> secret(2048, std::byte{'A'});
  secret[0] = std::byte{'g'};
  snitun::Credentials credentials;
  credentials.token = snitun::Secret(std::span{secret}.first(64));
  credentials.aes_key = snitun::Secret(std::span{secret}.first(32));
  credentials.aes_iv = snitun::Secret(std::span{secret}.first(16));
  credentials.protocol_version = setup & 3U;  // 3 is rejected by start()

  Driver driver;
  driver.max_channels = config.max_channels;
  driver.accept_mask = in.byte();
  snitun::Session session(config, std::move(credentials), identity, driver);
  driver.session = &session;
  if (session.start(driver.now + 30s)) return 0;

  std::vector<std::byte> buffer;
  bool in_flight = false;
  if ((setup & 0x80U) == 0) {
    // Most inputs start after the handshake; the others fuzz it.
    require(!session.next_batch(driver.now).empty());
    session.batch_written(driver.now);
    buffer.assign(32, std::byte{0x33});
    session.feed(buffer, driver.now);
    require(!session.next_batch(driver.now).empty());
    session.batch_written(driver.now);
    require(session.established());
  }
  const auto pick = [&](std::uint8_t n) -> snitun::ChannelId {
    if (driver.channels.empty()) return {n, n};  // a handle that never existed
    return driver.channels[n % driver.channels.size()];
  };

  while (!in.empty() && !session.ended()) {
    const std::uint8_t command = in.byte();
    const std::uint8_t arg = in.byte();
    switch (command % 14U) {
      case 12:
      case 13: {  // a frame: type, channel, payload_size and extra from `arg` and two more bytes
        static constexpr std::uint8_t types[8] = {0x01, 0x02, 0x02, 0x04, 0x08, 0x16, 0x32, 0x02};
        const std::uint8_t type = types[arg & 7U];
        const std::uint8_t shape = in.byte();
        const std::uint8_t length = in.byte();
        buffer.assign(32, std::byte{0});
        buffer[0] = static_cast<std::byte>((arg >> 3) & 7U);  // one of eight channel IDs
        buffer[16] = static_cast<std::byte>(type);
        std::size_t payload_size = 0;
        if (type == 0x02) payload_size = (shape & 0x80U) != 0 ? static_cast<std::size_t>(length) * 300U : length;
        if (type == 0x01 && (shape & 3U) == 1) payload_size = 16;
        if (type == 0x01 && (shape & 3U) == 2) payload_size = 32;
        if ((shape & 0x70U) == 0x70U) payload_size = length;  // also sizes the type does not allow
        buffer[19] = static_cast<std::byte>(payload_size >> 8);
        buffer[20] = static_cast<std::byte>(payload_size & 0xFFU);
        if (type == 0x01) {
          buffer[21] = static_cast<std::byte>((shape & 4U) != 0 ? '6' : '4');
          buffer[22] = static_cast<std::byte>(length);  // 0: the unspecified address
        }
        if (type == 0x08) std::memcpy(&buffer[21], (shape & 1U) != 0 ? "ping" : "pong", 4);
        // The payload follows in the same call or not at all, as `shape` says.
        if ((shape & 8U) != 0) {
          std::vector<std::byte> body(payload_size, std::byte{'d'});
          if (type == 0x01 && payload_size >= 2) {
            body[0] = buffer[21];
            body[1] = static_cast<std::byte>(length);
          }
          buffer.insert(buffer.end(), body.begin(), body.end());
        }
        driver.reaction = static_cast<std::uint8_t>(shape >> 4);
        session.feed(buffer, driver.now);
        break;
      }
      case 0:
      case 1:
      case 2: {  // server bytes; the session decrypts in place, so copy
        const auto bytes = in.take(command % 14U == 0 ? arg : static_cast<std::size_t>(arg) * 16U + 32U);
        buffer.assign(std::as_bytes(bytes).begin(), std::as_bytes(bytes).end());
        driver.reaction = arg;
        session.feed(buffer, driver.now);
        break;
      }
      case 3: {  // start a write
        if (in_flight) break;
        std::size_t total = 0;
        const auto batch = session.next_batch(driver.now);
        require(batch.size() <= 64);
        for (const snitun::ConstBuffer& piece : batch) {
          require(piece.data != nullptr && piece.size != 0);
          // Touch every byte, so that a stale buffer is a sanitizer report.
          const auto* bytes = static_cast<const volatile unsigned char*>(piece.data);
          unsigned sum = 0;
          for (std::size_t i = 0; i < piece.size; ++i) sum += bytes[i];
          (void)sum;
          total += piece.size;
        }
        in_flight = !batch.empty();
        require(session.wants_write() || !in_flight || total != 0);
        break;
      }
      case 4:  // the write completed
        if (in_flight) {
          in_flight = false;
          session.batch_written(driver.now);
        }
        break;
      case 5:
        driver.now += std::chrono::milliseconds(static_cast<unsigned>(arg) * 700U);
        session.on_time(driver.now);
        break;
      case 6: {
        const auto piece = std::as_bytes(std::span{driver.payload}).first(static_cast<std::size_t>(arg) * 270U + 1U);
        if ((arg & 1U) != 0) {
          session.write(pick(arg), piece);
        } else {
          // The owner is a heap object that the release frees: a second
          // release is a double free and a missing one a leak, and the
          // sanitizers report both.
          session.write_owned(
              pick(arg),
              snitun::OwnedBuffer{piece.data(), piece.size(),
                                  [](void* owner) noexcept { delete static_cast<int*>(owner); }, new int(0)});
        }
        break;
      }
      case 7:
        session.want_data(pick(arg), (arg & 0x80U) != 0);
        break;
      case 8:
        session.close(pick(arg), std::chrono::milliseconds(arg * 100), driver.now);
        break;
      case 9:
        session.abort(pick(arg));
        break;
      case 10:
        if (arg == 0xFF) session.transport_closed();
        if (arg == 0xFE) session.stop();
        break;
      default:
        if (const auto deadline = session.next_deadline()) {
          // A deadline in the past must be consumed by on_time, or a driver
          // would spin on it.
          if (*deadline > driver.now) driver.now = *deadline;
          session.on_time(driver.now);
        }
        break;
    }
    // A channel that is closing is no longer counted as open, but its
    // `on_close` is still to come.
    require(session.stats().channels_open <= driver.open.size());
    require(session.ended() == driver.ended);
  }
  return 0;
}
