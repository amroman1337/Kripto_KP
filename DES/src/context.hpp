#pragma once

#include "ciphers.hpp"
#include <future>
#include <istream>
#include <ostream>

enum class Mode { ECB, CBC, PCBC, CFB, OFB, CTR, RandomDelta };
enum class Padding { Zeros, ANSI_X923, PKCS7, ISO10126 };

class SymmetricContext {
    std::shared_ptr<const BlockCipher> cipher;
    Mode mode;
    Padding padding;
    Bytes iv;
    Bytes delta;
    std::size_t block;
    unsigned workers;
    static constexpr std::size_t chunkSize = 65536;

    static void add(Bytes& value, const Bytes& step) {
        unsigned carry = 0;
        for (std::size_t i = value.size(); i > 0; --i) {
            unsigned sum = value[i - 1] + step[i - 1] + carry;
            value[i - 1] = static_cast<std::uint8_t>(sum);
            carry = sum >> 8;
        }
    }

    static Bytes advance(Bytes value, const Bytes& step, std::size_t count) {
        Bytes part = step;
        while (count > 0) {
            if ((count & 1) != 0) {
                add(value, part);
            }
            add(part, part);
            count >>= 1;
        }
        return value;
    }

    void addPadding(Bytes& data) const {
        std::size_t count = block - data.size() % block;
        if (padding == Padding::Zeros && count == block) {
            return;
        }
        std::size_t oldSize = data.size();
        data.resize(oldSize + count, 0);
        if (padding == Padding::PKCS7) {
            std::fill(data.begin() + oldSize, data.end(), static_cast<std::uint8_t>(count));
        } else if (padding == Padding::ANSI_X923 || padding == Padding::ISO10126) {
            if (padding == Padding::ISO10126 && count > 1) {
                Bytes noise = randomBytes(count - 1);
                std::copy(noise.begin(), noise.end(), data.begin() + oldSize);
            }
            data.back() = static_cast<std::uint8_t>(count);
        }
    }

    void removePadding(Bytes& data) const {
        if (data.empty()) {
            throw std::runtime_error("Missing padding");
        }
        std::size_t count = data.back();
        if (count == 0 || count > block || count > data.size()) {
            throw std::runtime_error("Invalid padding length");
        }
        for (std::size_t i = data.size() - count; i + 1 < data.size(); ++i) {
            if (padding == Padding::PKCS7 && data[i] != count) {
                throw std::runtime_error("Invalid PKCS7 padding");
            }
            if (padding == Padding::ANSI_X923 && data[i] != 0) {
                throw std::runtime_error("Invalid ANSI X.923 padding");
            }
        }
        data.resize(data.size() - count);
    }

    Bytes transform(const Bytes& input, Bytes& state, bool decoding) const {
        Bytes output(input.size());
        std::size_t count = input.size() / block;
        bool parallel = mode == Mode::ECB || mode == Mode::CTR || mode == Mode::RandomDelta
            || (decoding && (mode == Mode::CBC || mode == Mode::CFB));

        auto work = [&](std::size_t begin, std::size_t end) {
            Bytes current(block);
            Bytes feedback = state;
            Bytes step(block, 0);
            step.back() = 1;
            if (mode == Mode::RandomDelta) {
                step = delta;
            }
            Bytes counter = advance(state, step, begin);

            for (std::size_t i = begin; i < end; ++i) {
                std::copy_n(input.begin() + i * block, block, current.begin());
                Bytes result;
                if (mode == Mode::ECB) {
                    result = decoding ? cipher->decrypt(current) : cipher->encrypt(current);
                } else if (mode == Mode::CTR) {
                    result = xorBytes(current, cipher->encrypt(counter));
                    add(counter, step);
                } else if (mode == Mode::RandomDelta) {
                    result = decoding ? xorBytes(cipher->decrypt(current), counter)
                                      : cipher->encrypt(xorBytes(current, counter));
                    add(counter, step);
                } else if (mode == Mode::OFB) {
                    feedback = cipher->encrypt(feedback);
                    result = xorBytes(current, feedback);
                } else if (mode == Mode::CBC || mode == Mode::CFB) {
                    if (decoding) {
                        Bytes previous = state;
                        if (i > 0) {
                            std::copy_n(input.begin() + (i - 1) * block, block, previous.begin());
                        }
                        result = mode == Mode::CBC ? xorBytes(cipher->decrypt(current), previous)
                                                   : xorBytes(current, cipher->encrypt(previous));
                    } else {
                        result = mode == Mode::CBC ? cipher->encrypt(xorBytes(current, feedback))
                                                   : xorBytes(current, cipher->encrypt(feedback));
                        feedback = result;
                    }
                } else {
                    result = decoding ? xorBytes(cipher->decrypt(current), feedback)
                                      : cipher->encrypt(xorBytes(current, feedback));
                    feedback = xorBytes(current, result);
                }
                std::copy(result.begin(), result.end(), output.begin() + i * block);
            }
            if (!parallel) {
                state = feedback;
            }
        };

        if (parallel && count >= 32 && workers > 1) {
            std::vector<std::future<void>> jobs;
            jobs.reserve(workers);
            for (unsigned i = 0; i < workers; ++i) {
                jobs.push_back(std::async(std::launch::async, work,
                    count * i / workers, count * (i + 1) / workers));
            }
            for (auto& job : jobs) {
                job.get();
            }
        } else {
            work(0, count);
        }

        if (count > 0 && (mode == Mode::CTR || mode == Mode::RandomDelta)) {
            Bytes step(block, 0);
            step.back() = 1;
            state = advance(state, mode == Mode::CTR ? step : delta, count);
        } else if (count > 0 && (mode == Mode::CBC || mode == Mode::CFB)) {
            const Bytes& last = decoding ? input : output;
            std::copy_n(last.end() - block, block, state.begin());
        }
        return output;
    }

    template<class Read, class Write>
    void process(Read read, Write write, std::uint64_t size,
                 std::uint64_t originalSize, bool decoding) const {
        Bytes state = iv;
        if (state.empty()) {
            state.resize(block, 0);
        }
        if (decoding && (size % block != 0 || (size == 0 && padding != Padding::Zeros))) {
            throw std::runtime_error("Invalid cipher text size");
        }

        std::uint64_t done = 0;
        bool first = true;
        while (done < size || (first && !decoding)) {
            first = false;
            std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(chunkSize, size - done));
            Bytes input(take);
            if (take > 0) {
                read(input.data(), take);
            }
            done += take;
            bool last = done == size;
            if (!decoding && last) {
                addPadding(input);
            }
            Bytes output = transform(input, state, decoding);
            if (decoding && last) {
                if (padding == Padding::Zeros) {
                    std::size_t count = static_cast<std::size_t>(size - originalSize);
                    for (std::size_t i = output.size() - count; i < output.size(); ++i) {
                        if (output[i] != 0) {
                            throw std::runtime_error("Invalid Zeros padding");
                        }
                    }
                    output.resize(output.size() - count);
                } else {
                    removePadding(output);
                }
            }
            if (!output.empty()) {
                write(output.data(), output.size());
            }
        }
    }

public:
    SymmetricContext(std::shared_ptr<const BlockCipher> cipher, Mode mode,
                     Padding padding, Bytes iv, Bytes delta, unsigned workers = 2)
        : cipher(std::move(cipher)), mode(mode), padding(padding),
          iv(std::move(iv)), delta(std::move(delta)), block(this->cipher ? this->cipher->blockSize() : 0),
          workers(workers) {
        if (!this->cipher || mode < Mode::ECB || mode > Mode::RandomDelta
            || padding < Padding::Zeros || padding > Padding::ISO10126) {
            throw std::invalid_argument("Invalid mode or padding");
        }
        if (workers < 1 || workers > 16) {
            throw std::invalid_argument("Worker count must be from 1 to 16");
        }
        if (mode != Mode::ECB && this->iv.size() != block) {
            throw std::invalid_argument("IV must match block size");
        }
        if (mode == Mode::RandomDelta
            && (this->delta.size() != block || (this->delta.back() & 1) == 0)) {
            throw std::invalid_argument("RandomDelta needs an odd block-sized delta");
        }
    }

    void run(std::istream& source, std::ostream& target, std::uint64_t size,
             std::uint64_t originalSize, bool decoding) const {
        if (decoding && padding == Padding::Zeros
            && (originalSize > size || size - originalSize >= block)) {
            throw std::runtime_error("Invalid original length");
        }
        std::uint64_t written = 0;
        auto read = [&](std::uint8_t* data, std::size_t count) {
            if (!source.read(reinterpret_cast<char*>(data), static_cast<std::streamsize>(count))) {
                throw std::runtime_error("File read error");
            }
        };
        auto write = [&](const std::uint8_t* data, std::size_t count) {
            if (!target.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(count))) {
                throw std::runtime_error("File write error");
            }
            written += count;
        };
        process(read, write, size, originalSize, decoding);
        if (decoding && written != originalSize) {
            throw std::runtime_error("Restored file length doesn't match header");
        }
    }
};
