# fuzz_mqtt_client (dropped target)

`fuzz_mqtt_client.cpp` connected a real `mqtt_client_t` to an in-process loopback broker that sent
the fuzz input as the broker's byte stream. It is no longer built or run because it hits a shallow
libhv use-after-free on almost every multi-packet input, so Mayhem's 5-iteration sanity probe fails
about half the time and the target makes no progress (582 edges and 17 testcases on runs 1-3).

## The bug

- `mqtt/mqtt_client.c` `on_packet` calls `hio_close(io)` on `DISCONNECT` or an unknown packet type
  (lines 404 and 408).
- `hio_close` -> `hio_done` -> `hio_free_readbuf` frees the read buffer.
- `hio_unpack_by_length_field` (`event/unpack.c:138`) then keeps parsing the rest of that buffer:
  heap-use-after-free in `varint_decode` (`base/hmath.h:52`); a variant crashes in the `memmove` at
  `event/unpack.c:193`.
- Any broker that sends `DISCONNECT` followed by more bytes in the same read triggers it.

## Reproducer

`crash-uaf-disconnect-then-bytes` (a CONNACK, SUBACK and PUBLISH, then bytes that make `on_packet` close the connection mid-buffer). To replay it,
build the harness the way `mayhem/build.sh` builds the others (`fuzz_common.h` is in
`mayhem/harnesses/`) and run:

    ./fuzz_mqtt_client mayhem/known-findings/fuzz_mqtt_client/crash-uaf-disconnect-then-bytes

`seeds/` holds the target's former seed corpus.
