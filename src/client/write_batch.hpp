// SPDX-License-Identifier: MPL-2.0
// Writing one batch of the session to a stream.
#pragma once

#include <cstddef>
#include <system_error>
#include <utility>

#include <asio/buffer.hpp>

namespace snitun::detail {

// A view of the buffers of one batch. Asio copies the sequence object into the
// write operation; copying this copies two pointers and allocates nothing.
struct BufferRange {
  using value_type = asio::const_buffer;
  using const_iterator = const asio::const_buffer*;
  const_iterator first = nullptr;
  const_iterator last = nullptr;
  const_iterator begin() const noexcept { return first; }
  const_iterator end() const noexcept { return last; }
};

/// Writes the buffers `[first, last)` to `stream` and calls `handler(ec)` once.
/// The array and the stream must stay valid until then; the array is changed.
///
/// Every call offers the stream all that is left. `asio::async_write` would
/// offer at most 64 KiB and 16 buffers per call, which splits each batch of
/// the session into several system calls.
template <typename Stream, typename Handler>
void write_batch(Stream& stream, asio::const_buffer* first, asio::const_buffer* last, Handler handler) {
  stream.async_write_some(BufferRange{first, last}, [&stream, first, last, handler = std::move(handler)](
                                                        std::error_code ec, std::size_t written) mutable {
    if (!ec) {
      while (first != last && written >= first->size()) written -= (first++)->size();
      if (first != last) {
        *first += written;
        return write_batch(stream, first, last, std::move(handler));
      }
    }
    handler(ec);
  });
}

}  // namespace snitun::detail
