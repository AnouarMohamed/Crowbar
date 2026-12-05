#include "crowbar/core.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

void expect(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

template <typename Function>
void expect_throw(Function function, const std::string& message) {
    try {
        function();
    } catch (const std::exception&) {
        return;
    }
    throw std::runtime_error(message);
}

}  // namespace

int main() {
    try {
        const auto single = crowbar::expand_target("192.0.2.5/32");
        expect(single.size() == 1 && single.front() == "192.0.2.5", "single-host CIDR");

        const auto cidr = crowbar::expand_target("192.0.2.4/30");
        expect(cidr.size() == 4 && cidr.front() == "192.0.2.4" &&
                   cidr.back() == "192.0.2.7", "CIDR expansion");

        const auto range = crowbar::expand_target("192.0.2.1 - 192.0.2.3");
        expect(range.size() == 3 && range[1] == "192.0.2.2", "range expansion");

        const auto wildcard = crowbar::expand_target("198.51.100.*");
        expect(wildcard.size() == 256 && wildcard.front() == "198.51.100.0" &&
                   wildcard.back() == "198.51.100.255", "wildcard expansion");

        const auto cross_octet_range = crowbar::expand_target("192.0.2.254-192.0.3.1");
        expect(cross_octet_range.size() == 4 && cross_octet_range[1] == "192.0.2.255" &&
                   cross_octet_range[2] == "192.0.3.0" && cross_octet_range.back() == "192.0.3.1",
               "range expansion across octets");

        const auto maximum_address = crowbar::expand_target("255.255.255.255");
        expect(maximum_address.size() == 1 && maximum_address.front() == "255.255.255.255",
               "maximum IPv4 address");

        const auto deduplicated = crowbar::expand_targets(
            {"192.0.2.1/32", "192.0.2.1", "192.0.2.2/32"});
        expect(deduplicated.size() == 2 && deduplicated[0] == "192.0.2.1" &&
                   deduplicated[1] == "192.0.2.2",
               "target deduplication preserves first-seen order");

        expect(crowbar::expand_target("192.0.2.0/24", 256).size() == 256,
               "allow expansion exactly at custom limit");
        expect_throw([] { crowbar::expand_target("192.0.2.0/24", 255); },
                     "enforce custom target limit");
        expect_throw([] { crowbar::expand_target("300.1.1.1"); }, "reject invalid IPv4");
        expect_throw([] { crowbar::expand_target("192.0.2.1/33"); }, "reject invalid prefix");
        expect_throw([] { crowbar::expand_target("192.0.2.0/15"); }, "enforce target cap");
        expect_throw([] { crowbar::expand_target("192.0.*.4294967296"); },
                     "reject overflowing wildcard octet");
        expect_throw([] { crowbar::expand_target("192.0.2.1/4294967328"); },
                     "reject overflowing CIDR prefix");
        expect_throw([] { crowbar::expand_target("192.0.2.-1"); }, "reject signed IPv4 octet");
        expect_throw([] { crowbar::expand_target("192.0.2.+1"); }, "reject explicit IPv4 sign");
        expect_throw([] { crowbar::expand_target("192.0.2.1/"); }, "reject empty CIDR prefix");

        std::cout << "All core tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Test failure: " << error.what() << '\n';
        return 1;
    }
}
