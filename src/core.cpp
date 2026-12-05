#include "crowbar/core.hpp"

#include <stdexcept>
#include <string_view>
#include <unordered_set>

namespace crowbar {
namespace {

std::string trim(const std::string& value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

unsigned parse_bounded_decimal(std::string_view text, unsigned maximum,
                               const std::string& error_message) {
    if (text.empty()) throw std::invalid_argument(error_message);

    unsigned value = 0;
    for (const char character : text) {
        if (character < '0' || character > '9') throw std::invalid_argument(error_message);
        const unsigned digit = static_cast<unsigned>(character - '0');
        if (value > maximum / 10 || (value == maximum / 10 && digit > maximum % 10)) {
            throw std::invalid_argument(error_message);
        }
        value = value * 10 + digit;
    }
    return value;
}

std::uint32_t parse_ipv4(const std::string& value) {
    const std::string error_message = "invalid IPv4 address: " + value;
    std::uint32_t address = 0;
    std::size_t start = 0;
    for (unsigned part = 0; part < 4; ++part) {
        const std::size_t end = value.find('.', start);
        if ((part < 3 && end == std::string::npos) ||
            (part == 3 && end != std::string::npos)) {
            throw std::invalid_argument(error_message);
        }
        const std::string_view token(value.data() + start,
                                     end == std::string::npos ? value.size() - start : end - start);
        const unsigned octet = parse_bounded_decimal(token, 255, error_message);
        address |= static_cast<std::uint32_t>(octet) << (24 - part * 8);
        if (end != std::string::npos) start = end + 1;
    }
    return address;
}

std::string format_ipv4(std::uint32_t value) {
    std::string result;
    for (unsigned part = 0; part < 4; ++part) {
        if (part != 0) result.push_back('.');
        const unsigned octet = static_cast<unsigned>((value >> (24 - part * 8)) & 0xffU);
        result += std::to_string(octet);
    }
    return result;
}

std::vector<std::string> expand_span(std::uint32_t first, std::uint32_t last,
                                    std::size_t limit) {
    if (last < first) throw std::invalid_argument("range end precedes range start");
    const std::uint64_t count = static_cast<std::uint64_t>(last) - first + 1;
    if (count > limit) throw std::length_error("target expression exceeds target limit");
    std::vector<std::string> result;
    result.reserve(static_cast<std::size_t>(count));
    for (std::uint64_t value = first; value <= last; ++value) {
        result.push_back(format_ipv4(static_cast<std::uint32_t>(value)));
    }
    return result;
}

std::vector<std::string> expand_wildcard(const std::string& expression,
                                         std::size_t limit) {
    std::vector<std::vector<unsigned>> octets;
    std::size_t start = 0;
    for (int part = 0; part < 4; ++part) {
        const std::size_t end = expression.find('.', start);
        if ((part < 3 && end == std::string::npos) ||
            (part == 3 && end != std::string::npos)) {
            throw std::invalid_argument("wildcard target must contain four IPv4 octets");
        }
        const std::string token = expression.substr(
            start, end == std::string::npos ? std::string::npos : end - start);
        std::vector<unsigned> values;
        if (token == "*") {
            values.reserve(256);
            for (unsigned i = 0; i <= 255; ++i) values.push_back(i);
        } else {
            values.push_back(parse_bounded_decimal(
                token, 255, "invalid wildcard target octet: " + token));
        }
        octets.push_back(std::move(values));
        if (end != std::string::npos) start = end + 1;
    }

    std::uint64_t count = 1;
    for (const auto& part : octets) {
        if (count > limit / part.size()) {
            throw std::length_error("target expression exceeds target limit");
        }
        count *= part.size();
    }

    std::vector<std::string> result;
    result.reserve(static_cast<std::size_t>(count));
    for (const auto a : octets[0]) {
        for (const auto b : octets[1]) {
            for (const auto c : octets[2]) {
                for (const auto d : octets[3]) {
                    result.push_back(std::to_string(a) + "." + std::to_string(b) + "." +
                                     std::to_string(c) + "." + std::to_string(d));
                }
            }
        }
    }
    return result;
}

}  // namespace

std::vector<std::string> expand_target(const std::string& raw_expression,
                                       std::size_t limit) {
    const std::string expression = trim(raw_expression);
    if (expression.empty()) throw std::invalid_argument("target expression is empty");
    if (limit == 0) throw std::invalid_argument("target limit must be positive");

    if (expression.find('*') != std::string::npos) {
        return expand_wildcard(expression, limit);
    }

    const auto dash = expression.find('-');
    if (dash != std::string::npos) {
        if (expression.find('-', dash + 1) != std::string::npos) {
            throw std::invalid_argument("invalid IPv4 range: " + expression);
        }
        return expand_span(parse_ipv4(trim(expression.substr(0, dash))),
                           parse_ipv4(trim(expression.substr(dash + 1))), limit);
    }

    const auto slash = expression.find('/');
    if (slash != std::string::npos) {
        if (expression.find('/', slash + 1) != std::string::npos) {
            throw std::invalid_argument("invalid CIDR target: " + expression);
        }
        const std::uint32_t address = parse_ipv4(trim(expression.substr(0, slash)));
        const std::string mask_text = trim(expression.substr(slash + 1));
        const unsigned prefix = parse_bounded_decimal(
            mask_text, 32, "CIDR prefix must be between 0 and 32");
        const std::uint64_t count = std::uint64_t{1} << (32 - prefix);
        if (count > limit) throw std::length_error("target expression exceeds target limit");
        const std::uint32_t mask = prefix == 0 ? 0U : (0xffffffffU << (32 - prefix));
        const std::uint32_t first = address & mask;
        const std::uint32_t last = first | ~mask;
        return expand_span(first, last, limit);
    }

    return {format_ipv4(parse_ipv4(expression))};
}

std::vector<std::string> expand_targets(const std::vector<std::string>& expressions,
                                        std::size_t limit) {
    std::vector<std::string> result;
    std::unordered_set<std::string> seen;
    for (const auto& expression : expressions) {
        const auto expanded = expand_target(expression, limit);
        for (const auto& address : expanded) {
            if (seen.insert(address).second) {
                if (result.size() >= limit) {
                    throw std::length_error("combined targets exceed target limit");
                }
                result.push_back(address);
            }
        }
    }
    return result;
}

}  // namespace crowbar
