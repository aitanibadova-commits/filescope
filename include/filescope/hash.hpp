#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace filescope {

// Streaming implementations of MD5 (RFC 1321), SHA-1 (FIPS 180-4) and SHA-256 (FIPS 180-4).
class Md5 {
public:
    Md5();
    void update(std::span<const std::uint8_t> data);
    std::array<std::uint8_t, 16> finish();

private:
    void block(const std::uint8_t* p);
    std::uint32_t h_[4];
    std::uint8_t buf_[64];
    std::size_t len_ = 0;
    std::uint64_t total_ = 0;
};

class Sha1 {
public:
    Sha1();
    void update(std::span<const std::uint8_t> data);
    std::array<std::uint8_t, 20> finish();

private:
    void block(const std::uint8_t* p);
    std::uint32_t h_[5];
    std::uint8_t buf_[64];
    std::size_t len_ = 0;
    std::uint64_t total_ = 0;
};

class Sha256 {
public:
    Sha256();
    void update(std::span<const std::uint8_t> data);
    std::array<std::uint8_t, 32> finish();

private:
    void block(const std::uint8_t* p);
    std::uint32_t h_[8];
    std::uint8_t buf_[64];
    std::size_t len_ = 0;
    std::uint64_t total_ = 0;
};

std::string to_hex(std::span<const std::uint8_t> bytes);
std::string md5_hex(std::span<const std::uint8_t> data);
std::string sha1_hex(std::span<const std::uint8_t> data);
std::string sha256_hex(std::span<const std::uint8_t> data);

// Shannon entropy in bits per byte (0..8).
double entropy(std::span<const std::uint8_t> data);

}  // namespace filescope
