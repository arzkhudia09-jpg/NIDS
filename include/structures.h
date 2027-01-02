#ifndef STRUCTURE_H
#define STRUCTURE_H

#include <iostream>
#include <string>
#include <pcap.h>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <chrono>
#include <cstdint>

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

struct NetworkActivity {
    std::unordered_set<uint16_t> uniquePorts;

    unsigned long long synCount = 0;
    unsigned long long icmpCount = 0;
    std::chrono::steady_clock::time_point windowStart = std::chrono::steady_clock::now();
};

struct DetectionState {
    // ARP detection
    std::unordered_map<std::string, std::string> arpTable;
    std::unordered_set<std::string> reportedConflicts;
    
    unsigned long long arpAlerts = 0;

    // Network activity detection
    std::unordered_map<std::string, NetworkActivity> activity;
    
    unsigned long long portAlerts = 0;
    unsigned long long synAlerts = 0;
    unsigned long long icmpAlerts = 0;
};

struct CaptureStats {
    // General statistics
    unsigned long long packetCount = 0;
    unsigned long long totalBytes = 0;
    unsigned long long totalOriginalBytes = 0;
    unsigned long long truncatedPackets = 0;

    // Ethernet payload statistics
    unsigned long long ipv4 = 0;
    unsigned long long ipv6 = 0;
    unsigned long long arp = 0;
    unsigned long long other = 0;

    // Upper-layer protocol statistics
    unsigned long long tcp = 0;
    unsigned long long udp = 0;
    unsigned long long icmp = 0;
    unsigned long long icmp6 = 0;

    DetectionState detection;
};

enum class Severity{
    Low,
    Medium,
    High,
    Critical
};

#endif 