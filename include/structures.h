#ifndef STRUCTURE_H
#define STRUCTURE_H

#include <iostream>
#include <string>
#include <pcap.h>
#include <vector>

struct interfaceInfo {
    std::string name;
    std::string description;
    bpf_u_int32 flag;
};

struct packetInfo {
    int SNAPLEN = 262144;
    int PROMISCUOUS_MODE = 0;
    int READ_TIMEOUT_MS = 1000;
};

struct CapturedPacket {
    pcap_pkthdr metadata{};
    std::vector<u_char> data;
};

struct CaptureStats {
    unsigned long long packetCount = 0;
    unsigned long long totalBytes = 0;
    unsigned long long totalOriginalBytes = 0;
    unsigned long long truncatedPackets = 0;
};


#endif 