# Splits the message into blocks for the pure Crystal backends, which can only
# process whole blocks until the end of the message. A partial block is kept
# until the next `update` completes it or `final` closes the message.
# :nodoc:
module Crypto::Poly1305::Buffered
  @partial = StaticArray(UInt8, 16).new(0_u8)
  @partial_size = 0

  # Processes a message fragment of any size.
  def update(msg : Bytes)
    if @partial_size > 0
      size = Math.min(BLOCK_SIZE - @partial_size, msg.size)
      msg[0, size].copy_to(@partial.to_slice + @partial_size)
      @partial_size += size
      msg += size
      return if @partial_size < BLOCK_SIZE
      process_blocks(@partial.to_slice)
      @partial_size = 0
    end

    rest = msg.size % BLOCK_SIZE
    process_blocks(msg[0, msg.size - rest]) if msg.size > rest
    if rest > 0
      msg[msg.size - rest, rest].copy_to(@partial.to_slice)
      @partial_size = rest
    end
  end

  # Processes *msg*, whose size is a multiple of the block size.
  private abstract def process_blocks(msg : Bytes)

  # Processes the end of the message, which is shorter than a block.
  private abstract def process_last(msg : Bytes)

  private def flush : Nil
    process_last(@partial.to_slice[0, @partial_size]) if @partial_size > 0
    @partial_size = 0
  end
end
