// cpp/can_send.cpp -- raw SocketCAN frame sender / replayer (C++).
//
// The Python tooling in this lab uses python-can's virtual bus so it runs
// without kernel modules. This C++ utility talks to a REAL SocketCAN interface
// (e.g. vcan0 created by scripts/setup_vcan.sh) via a raw AF_CAN socket -- the
// same primitive production tooling uses, and the reason "C++" and "SocketCAN"
// are on the stack list.
//
// Build:   make            (see cpp/Makefile)
// Usage:   ./can_send vcan0 244 00 3c 00 00 00 00     # send one frame
//          ./can_send vcan0 --replay capture.log      # replay a candump file
//
// Note: requires Linux with SocketCAN; will not build/run on non-Linux hosts.

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <linux/can.h>
#include <linux/can/raw.h>

static int open_can(const char *ifname) {
    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (s < 0) { perror("socket"); return -1; }

    struct ifreq ifr;
    std::memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(s, SIOCGIFINDEX, &ifr) < 0) { perror("ioctl"); close(s); return -1; }

    struct sockaddr_can addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.can_family = AF_CAN;
    addr.can_ifindex = ifr.ifr_ifindex;
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(s); return -1;
    }
    return s;
}

static int send_frame(int s, canid_t id, const std::vector<unsigned char> &data) {
    struct can_frame f;
    std::memset(&f, 0, sizeof(f));
    f.can_id = id;
    f.can_dlc = static_cast<__u8>(data.size() > 8 ? 8 : data.size());
    for (int i = 0; i < f.can_dlc; ++i) f.data[i] = data[i];
    if (write(s, &f, sizeof(f)) != sizeof(f)) { perror("write"); return -1; }
    return 0;
}

static int replay(int s, const char *path) {
    std::ifstream in(path);
    if (!in) { std::perror("open capture"); return 1; }
    std::string line;
    long count = 0;
    while (std::getline(in, line)) {
        std::istringstream iss(line);
        std::string ts, idhex, dlc, datahex;
        if (!(iss >> ts >> idhex >> dlc)) continue;
        iss >> datahex;  // may be empty for zero-length frames
        canid_t id = static_cast<canid_t>(std::strtoul(idhex.c_str(), nullptr, 16));
        std::vector<unsigned char> data;
        for (size_t i = 0; i + 1 < datahex.size(); i += 2)
            data.push_back(static_cast<unsigned char>(
                std::strtoul(datahex.substr(i, 2).c_str(), nullptr, 16)));
        if (send_frame(s, id, data) == 0) ++count;
    }
    std::printf("[cpp] replayed %ld frames from %s\n", count, path);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        std::fprintf(stderr,
            "usage: %s <iface> <id_hex> <b0> .. <b7>\n"
            "       %s <iface> --replay <capture.log>\n", argv[0], argv[0]);
        return 2;
    }
    int s = open_can(argv[1]);
    if (s < 0) return 1;

    int rc = 0;
    if (std::string(argv[2]) == "--replay" && argc >= 4) {
        rc = replay(s, argv[3]);
    } else {
        canid_t id = static_cast<canid_t>(std::strtoul(argv[2], nullptr, 16));
        std::vector<unsigned char> data;
        for (int i = 3; i < argc && i < 11; ++i)
            data.push_back(static_cast<unsigned char>(
                std::strtoul(argv[i], nullptr, 16)));
        rc = send_frame(s, id, data);
        if (rc == 0) std::printf("[cpp] sent id=0x%X dlc=%zu on %s\n",
                                 id, data.size(), argv[1]);
    }
    close(s);
    return rc;
}
