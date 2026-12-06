"""Write a tiny, randomly initialised Llama-architecture GGUF file.

The model is useless - it emits gibberish - but it is *valid*, so a real
Ollama server loads and serves it. That is all the protocol-level tests in
this package need: real HTTP, real streaming, real embeddings and real error
responses, without downloading any model weights (which CI and sandboxes
often cannot do).

Two flavours, as with real models:

* completion (`embedding=False`): `/api/generate` works; `/api/embed` is
  refused by the server (no pooling metadata), like any generation model.
* embedding (`embedding=True`): declares a pooling type, so the server
  reports the `embedding` capability and serves `/api/embed`.
"""

from __future__ import annotations

from pathlib import Path

# `gguf` is imported inside `write_toy_gguf`, not here: pytest imports every
# test module at collection time even when deselected, and this suite is
# opt-in, so a missing optional package must not break the ordinary run.

EMBEDDING_DIMENSION = 64

_N_HEAD = 4
_N_FF = 128
_N_LAYER = 2
_CONTEXT_LENGTH = 8192


def write_toy_gguf(path: Path, *, name: str, embedding: bool) -> None:
    """Write a toy model to `path`. The weights are seeded, so it is reproducible."""
    import gguf  # the dev extra provides it
    import numpy as np

    rng = np.random.default_rng(0)
    head_dim = EMBEDDING_DIMENSION // _N_HEAD

    # Byte-level SentencePiece-style vocabulary: <unk>, <s>, </s>, 256 byte
    # tokens (so any text can be encoded), and the word-boundary marker.
    tokens = ["<unk>", "<s>", "</s>"] + [f"<0x{b:02X}>" for b in range(256)] + ["\u2581"]
    token_types = [2, 3, 3] + [6] * 256 + [1]  # unknown, control, control, byte x256, normal
    vocab_size = len(tokens)

    writer = gguf.GGUFWriter(str(path), "llama")
    writer.add_name(name)
    writer.add_context_length(_CONTEXT_LENGTH)
    writer.add_embedding_length(EMBEDDING_DIMENSION)
    writer.add_block_count(_N_LAYER)
    writer.add_feed_forward_length(_N_FF)
    writer.add_head_count(_N_HEAD)
    writer.add_head_count_kv(_N_HEAD)
    writer.add_rope_dimension_count(head_dim)
    writer.add_layer_norm_rms_eps(1e-5)
    writer.add_vocab_size(vocab_size)
    writer.add_file_type(0)  # all F32
    if embedding:
        writer.add_pooling_type(gguf.PoolingType.MEAN)
    writer.add_tokenizer_model("llama")
    writer.add_token_list(tokens)
    writer.add_token_scores([0.0] * vocab_size)
    writer.add_token_types(token_types)
    writer.add_bos_token_id(1)
    writer.add_eos_token_id(2)
    writer.add_unk_token_id(0)
    writer.add_add_bos_token(True)

    def weights(tensor_name: str, *shape: int) -> None:
        writer.add_tensor(tensor_name, (rng.standard_normal(shape) * 0.02).astype(np.float32))

    def ones(tensor_name: str, size: int) -> None:
        writer.add_tensor(tensor_name, np.ones(size, dtype=np.float32))

    weights("token_embd.weight", vocab_size, EMBEDDING_DIMENSION)
    ones("output_norm.weight", EMBEDDING_DIMENSION)
    weights("output.weight", vocab_size, EMBEDDING_DIMENSION)
    for layer in range(_N_LAYER):
        ones(f"blk.{layer}.attn_norm.weight", EMBEDDING_DIMENSION)
        for projection in ("attn_q", "attn_k", "attn_v", "attn_output"):
            weights(f"blk.{layer}.{projection}.weight", EMBEDDING_DIMENSION, EMBEDDING_DIMENSION)
        ones(f"blk.{layer}.ffn_norm.weight", EMBEDDING_DIMENSION)
        weights(f"blk.{layer}.ffn_gate.weight", _N_FF, EMBEDDING_DIMENSION)
        weights(f"blk.{layer}.ffn_up.weight", _N_FF, EMBEDDING_DIMENSION)
        weights(f"blk.{layer}.ffn_down.weight", EMBEDDING_DIMENSION, _N_FF)

    writer.write_header_to_file()
    writer.write_kv_data_to_file()
    writer.write_tensors_to_file()
    writer.close()
