require "./spec_helper"

describe Crypto::AeadChacha20Poly1305 do
  it "2.8.2.  Example and Test Vector for AEAD_CHACHA20_POLY1305" do
    mem = IO::Memory.new

    key = Crypto::Hex.bytes(<<-HEX
      80 81 82 83 84 85 86 87 88 89 8a 8b 8c 8d 8e 8f
      90 91 92 93 94 95 96 97 98 99 9a 9b 9c 9d 9e 9f
      HEX
    )
    # nonce = 32-bit fixed-common part + IV
    nonce = Crypto::Hex.bytes("07 00 00 00 40 41 42 43 44 45 46 47")
    aead = Crypto::AeadChacha20Poly1305.new(key, nonce, mem)

    aad = Crypto::Hex.bytes("50 51 52 53 c0 c1 c2 c3 c4 c5 c6 c7")
    aead.aad(aad)

    plaintext = Crypto::Hex.bytes(<<-HEX
      4c 61 64 69 65 73 20 61 6e 64 20 47 65 6e 74 6c
      65 6d 65 6e 20 6f 66 20 74 68 65 20 63 6c 61 73
      73 20 6f 66 20 27 39 39 3a 20 49 66 20 49 20 63
      6f 75 6c 64 20 6f 66 66 65 72 20 79 6f 75 20 6f
      6e 6c 79 20 6f 6e 65 20 74 69 70 20 66 6f 72 20
      74 68 65 20 66 75 74 75 72 65 2c 20 73 75 6e 73
      63 72 65 65 6e 20 77 6f 75 6c 64 20 62 65 20 69
      74 2e
      HEX
    )
    aead.update(plaintext)

    tag = aead.final
    buf = mem.to_slice
    to_hex(buf).should eq(only_hex(<<-HEX
      50 51 52 53 c0 c1 c2 c3 c4 c5 c6 c7 00 00 00 00
      d3 1a 8d 34 64 8e 60 db 7b 86 af bc 53 ef 7e c2
      a4 ad ed 51 29 6e 08 fe a9 e2 b5 a7 36 ee 62 d6
      3d be a4 5e 8c a9 67 12 82 fa fb 69 da 92 72 8b
      1a 71 de 0a 9e 06 0b 29 05 d6 a5 b6 7e cd 3b 36
      92 dd bd 7f 2d 77 8b 8c 98 03 ae e3 28 09 1b 58
      fa b3 24 e4 fa d6 75 94 55 85 80 8b 48 31 d7 bc
      3f f4 de f0 8e 4b 7a 9d e5 76 d2 65 86 ce c6 4b
      61 16 00 00 00 00 00 00 00 00 00 00 00 00 00 00
      0c 00 00 00 00 00 00 00 72 00 00 00 00 00 00 00
      HEX
    ))
    to_hex(tag).should eq(only_hex("1a:e1:0b:59:4f:09:e2:6a:7e:90:2e:cb:d0:60:06:91"))

    mem = IO::Memory.new
    aead = Crypto::AeadChacha20Poly1305.new(key, nonce, mem)

    aad2 = aead.decrypt(buf, tag)
    aad2.should eq(aad)
    mem.to_slice.should eq(plaintext)
  end

  describe ".encrypt/.decrypt" do
    it "2.8.2.  Example and Test Vector for AEAD_CHACHA20_POLY1305" do
      key = Crypto::Hex.bytes(<<-HEX
        80 81 82 83 84 85 86 87 88 89 8a 8b 8c 8d 8e 8f
        90 91 92 93 94 95 96 97 98 99 9a 9b 9c 9d 9e 9f
        HEX
      )
      nonce = Crypto::Hex.bytes("07 00 00 00 40 41 42 43 44 45 46 47")
      aad = Crypto::Hex.bytes("50 51 52 53 c0 c1 c2 c3 c4 c5 c6 c7")
      plaintext = Crypto::Hex.bytes(<<-HEX
        4c 61 64 69 65 73 20 61 6e 64 20 47 65 6e 74 6c
        65 6d 65 6e 20 6f 66 20 74 68 65 20 63 6c 61 73
        73 20 6f 66 20 27 39 39 3a 20 49 66 20 49 20 63
        6f 75 6c 64 20 6f 66 66 65 72 20 79 6f 75 20 6f
        6e 6c 79 20 6f 6e 65 20 74 69 70 20 66 6f 72 20
        74 68 65 20 66 75 74 75 72 65 2c 20 73 75 6e 73
        63 72 65 65 6e 20 77 6f 75 6c 64 20 62 65 20 69
        74 2e
        HEX
      )

      ciphertext, tag = Crypto::AeadChacha20Poly1305.encrypt(key, nonce, aad, plaintext)

      to_hex(tag).should eq(only_hex("1a:e1:0b:59:4f:09:e2:6a:7e:90:2e:cb:d0:60:06:91"))
      Crypto::AeadChacha20Poly1305.decrypt(key, nonce, aad, ciphertext, tag).should eq(plaintext)
    end

    it "raises TagException when the tag does not match" do
      key = Crypto::Hex.bytes("00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f")
      nonce = Crypto::Hex.bytes("00:00:00:09:00:00:00:4a:00:00:00:00")
      aad = "header".to_slice
      plaintext = "Hello World!".to_slice

      ciphertext, tag = Crypto::AeadChacha20Poly1305.encrypt(key, nonce, aad, plaintext)
      tag[0] ^= 0xff_u8

      expect_raises(Crypto::TagException) do
        Crypto::AeadChacha20Poly1305.decrypt(key, nonce, aad, ciphertext, tag)
      end
    end

    describe "alignment" do
      key = Crypto::Hex.bytes("00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f")
      nonce = Crypto::Hex.bytes("00:00:00:09:00:00:00:4a:00:00:00:00")
      aligned = Crypto::Hex.bytes("01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef")
      unaligned = "Hello World!".to_slice

      test_cases = [
        {"aligned   - unaligned", aligned, unaligned},
        {"unaligned -   aligned", unaligned, aligned},
        {"aligned   -   aligned", aligned, aligned},
        {"unaligned - unaligned", unaligned, unaligned},
      ]

      test_cases.each do |name, aad, data|
        it name do
          ciphertext, tag = Crypto::AeadChacha20Poly1305.encrypt(key, nonce, aad, data)
          Crypto::AeadChacha20Poly1305.decrypt(key, nonce, aad, ciphertext, tag).should eq(data)
        end
      end
    end
  end

  describe "alignment" do
    key = Crypto::Hex.bytes("00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f")
    nonce = Crypto::Hex.bytes("00:00:00:09:00:00:00:4a:00:00:00:00")
    aligned = Crypto::Hex.bytes("01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef")
    unaligned = "Hello World!".to_slice

    test_cases = [
      {"aligned   - unaligned", aligned, unaligned},
      {"unaligned -   aligned", unaligned, aligned},
      {"aligned   -   aligned", aligned, aligned},
      {"unaligned - unaligned", unaligned, unaligned},
    ]

    test_cases.each do |name, aad, data|
      it name do
        ciphertext = IO::Memory.new
        aead = Crypto::AeadChacha20Poly1305.new(key, nonce, ciphertext)
        aead.aad(aad)
        aead.update(data)
        tag = aead.final

        plaintext = IO::Memory.new
        aead = Crypto::AeadChacha20Poly1305.new(key, nonce, plaintext)
        aad_out = aead.decrypt(ciphertext.to_slice, tag)
        aad_out.should eq(aad)
        plaintext.to_slice.should eq(data)
      end
    end
  end

  describe "streaming interface" do
    key = Bytes.new(32, &.to_u8)
    nonce = Bytes.new(12, &.to_u8)
    data = Bytes.new(200) { |i| (i &* 7).to_u8! }

    [16, 32, 48, 64, 80, 128].each do |chunk|
      it "produces the RFC 8439 ciphertext for #{chunk} byte updates" do
        mem = IO::Memory.new
        aead = Crypto::AeadChacha20Poly1305.new(key, nonce, mem)
        aead.aad("header".to_slice)
        0.step(to: data.size - 1, by: chunk) { |i| aead.update(data[i, Math.min(chunk, data.size - i)]) }
        tag = aead.final

        ciphertext, expected_tag = Crypto::AeadChacha20Poly1305.encrypt(key, nonce, "header".to_slice, data)
        mem.to_slice[16, data.size].should eq(ciphertext)
        tag.should eq(expected_tag)
      end
    end

    it "decrypts messages without additional data" do
      mem = IO::Memory.new
      aead = Crypto::AeadChacha20Poly1305.new(key, nonce, mem)
      aead.update(data)
      tag = aead.final

      plaintext = IO::Memory.new
      aead = Crypto::AeadChacha20Poly1305.new(key, nonce, plaintext)
      aead.decrypt(mem.to_slice, tag).should be_empty
      plaintext.to_slice.should eq(data)
    end
  end

  it "rejects tags of the wrong size" do
    key = Bytes.new(32)
    nonce = Bytes.new(12)
    ciphertext, tag = Crypto::AeadChacha20Poly1305.encrypt(key, nonce, Bytes.empty, "x".to_slice)
    [tag[0, 0], tag[0, 15]].each do |short|
      expect_raises(Crypto::TagException) do
        Crypto::AeadChacha20Poly1305.decrypt(key, nonce, Bytes.empty, ciphertext, short)
      end
    end
  end
end
