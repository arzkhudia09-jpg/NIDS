#ifndef FUNCTION_H
#define FUNCTION_H

#include <iostream>
#include "./structures.h"
#include <ctime>
#include <iomanip>
#include <cstdint>
#include <cstddef>
#include <sstream>
#include <arpa/inet.h>
#include <algorithm>
#include "detection_engine.h"

uint16_t readBE16(const u_char* data){
    return static_cast<uint16_t>((data[0] << 8) | data[1]);
}

uint32_t readBE32(const u_char* data){
    return (static_cast<uint32_t>(data[0] << 24) |
            static_cast<uint32_t>(data[1] << 16) |
            static_cast<uint32_t>(data[2] << 8) |
            static_cast<uint32_t>(data[3]));
}

std::string formateMac(const u_char* mac){
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    
    for(int i = 0; i < 6; i++){
        if(i != 0){
            output << ":";
        }
        output << std::setw(2) << static_cast<int>(mac[i]);
    }
    
    return output.str();
}

std::string formateIPv4(const u_char* ip){
    std::ostringstream output;
    
    for(int i = 0; i < 4; i++){
        if(i != 0){
            output << ".";
        }

        output << static_cast<int>(ip[i]);
    }
    return output.str();
}

std::string formateIPv6(const u_char* ip){
    char buffer[INET6_ADDRSTRLEN] = {};
    
    if(inet_ntop(AF_INET6, ip, buffer, sizeof(buffer)) == nullptr){
        return "Invalid IPv6.\n";
    }
    return buffer;
}

std::string getProtocolName(uint8_t protocol){
switch(protocol){
        case 1: return "ICMP";
        case 2: return "TCP";
        case 17: return "UDP";
        case 47: return "GRE";
        case 50: return "ESP";
        case 58: return "ICMPv6";
        default : return "Other";
    }
}

void printTCPFlag(uint8_t flags){
    std::cout << "TCP Flags: ";

    if(flags == 0){
        std::cout <<"None.\n";
    }
    if(flags & 0x01) std::cout << "FIN ";
    if(flags & 0x02) std::cout << "SYN ";
    if(flags & 0x04) std::cout << "RST ";
    if(flags & 0x08) std::cout << "PSH ";
    if(flags & 0x10) std::cout << "ACK ";
    if(flags & 0x20) std::cout << "URG ";
    if(flags & 0x40) std::cout << "ECE ";
    if(flags & 0x80) std::cout << "CWR ";

    std::cout << "\n";
}

void parseTCP(const u_char* packet, std::size_t length, const std::string& sourceIP, const std::string& destinationIP, DetectionState& detection){
    if(length < 20){
        std::cerr << "\nIncomplete TCP header.\n";
        return;
    }

    uint16_t sourcePort = readBE16(packet);
    uint16_t destinationPort = readBE16(packet + 2);

    uint32_t sequenceNumber = readBE32(packet + 4);
    uint32_t acknowledgmentNumber = readBE32(packet + 8);

    std::size_t headerLength = (packet[12] >> 4) * 4;

    if(headerLength < 20 || headerLength > length){
        std::cerr << "Invalid or incomplete TCP header length.\n";
        return;
    }
    
    uint8_t flags = packet[13];

    // network detection infos
    bool syn = (flags & 0x02) != 0;
    bool ack = (flags & 0x10) != 0;
    bool rst = (flags & 0x04) != 0;
    bool fin = (flags & 0x01) != 0;

    if(syn && !ack && !rst && !fin){
        detectPortActivity(sourceIP, destinationIP, destinationPort, detection);
        detectSYNActivity(sourceIP, destinationIP, detection);
    }

    uint16_t windowSize = readBE16(packet + 14);
    std::size_t payloadLength = length - headerLength;

    std::cout << "\nTCP Header:\n";
    std::cout << "-----------------\n";
    std::cout << "Source Port: " << sourcePort << "\n";
    std::cout << "Destination Port: " << destinationPort << "\n";
    std::cout << "Sequence Number: " << sequenceNumber << "\n";
    std::cout << "Acknowledgment Number: " << acknowledgmentNumber << "\n";
    std::cout << "Header Length: " << headerLength << " bytes\n";
    printTCPFlag(flags);
    std::cout << "Window Size: " << windowSize << "\n";
    std::cout << "Captured Payload Lenght: " << payloadLength << " bytes\n";
}

void parseUDP(const u_char* packet, std::size_t length){
    if(length < 8){
        std::cerr << "\nIncomplete UDP header.\n";
        return;
    }

    uint16_t sourcePort = readBE16(packet);
    uint16_t destinationPort = readBE16(packet + 2);

    uint16_t udpLength = readBE16(packet + 4) ;
    uint16_t checksum = readBE16(packet + 6);

    if(udpLength < 8){
        std::cerr << "Invalid UDP length.\n";
        return;
    }

    std::cout << "\nUDP Header:\n";
    std::cout << "------------------\n";
    std::cout << "Source Port: " << sourcePort << "\n";
    std::cout << "Destnation Port: " << destinationPort << "\n";
    std::cout << "UDP Length: " << udpLength << " bytes\n";
    std::cout << "Checksum: " << checksum << "\n";
    std::cout << "Payload Lenght: " << udpLength - 8 << "\n";

    if(udpLength > length){
        std::cerr << "UDP data incomplete or truncated.\n";
    }
}

void parseICMP(const u_char* packet, std::size_t length, bool isIPv6, const std::string& sourceIP, const std::string& destinationIP, DetectionState& detection){
    if(length < 4){
        std::cerr << "\nIncomplete ICMP header.\n";
        return;
    }

    uint8_t type = packet[0];
    uint8_t code = packet[1];
    uint16_t checksum = readBE16(packet + 2);

    std::cout << (isIPv6 ? "\nICMPv6 Header\n" : "\nICMP Header\n");
    std::cout << "----------------------\n";
    std::cout << "Type: " << static_cast<int>(type) << "\n";
    std::cout << "Code: " << static_cast<int>(code) << "\n";
    std::cout << "Checksum: " << checksum << "\n";

    bool request = type == (isIPv6 ? 128 : 8);
    bool reply = type == (isIPv6 ? 129 : 0);

    if(request || reply){
        if(length < 8 || code != 0){
            std::cerr << "\nInvalid or imcomplete echo header.\n";
            return;
        }

        if(request){
            detectICMPActivity(sourceIP, destinationIP, detection);
        }
        
        uint16_t identifier = readBE16(packet + 4);
        uint16_t sequenceNumber = readBE16(packet + 6);

        std::cout << "Message: " << (request ? "Echo Request" : "Echo Reply") << "\n";
        std::cout << "Identifier: " << identifier << "\n";
        std::cout << "Sequence Number: " << sequenceNumber << "\n";
        std::cout << "Captured Data Length: " << length - 8 << " bytes\n";
    }
    else{
        std::cout << "Message: Other ICMP Message\n";
    }
}

void parseIPv4(const u_char* packet, std::size_t length, CaptureStats& stats){
    if(length < 20){
        std::cerr << "\nIncomplete IPv4 header.\n";
        return;
    }

    uint8_t version = packet[0] >> 4;
    uint8_t ihl = packet[0] & 0x0F;
    std::size_t headerLength = ihl * 4;
    
    if(version != 4 || headerLength < 20 || headerLength > length){
        std::cerr << "\nInvalid or incomplete IPv4 header.\n";
        return;
    }
    uint16_t totalLength = readBE16(packet + 2);
    uint16_t identification = readBE16(packet + 4);
    uint16_t fragment = readBE16(packet + 6);

    if(totalLength < headerLength){
        std::cerr << "\nInvalid IPv4 total length.\n";
        return;
    }

    uint8_t ttl = packet[8];
    uint8_t protocol = packet[9];

    std::string sourceIP = formateIPv4(packet + 12);
    std::string destinationIP = formateIPv4(packet + 16);

    std::cout << "\nIPv4 Header\n";
    std::cout << "---------------\n";
    std::cout << "Version: " << static_cast<int>(version) << "\n";
    std::cout << "Header Length: " << headerLength << " bytes\n";
    std::cout << "Total Length: " << totalLength << " bytes\n";
    std::cout << "Identification: " << identification << "\n";
    std::cout << "TTL: " << static_cast<int>(ttl) << "\n";
    std::cout << "Protocol: " << getProtocolName(protocol) << "\n";
    std::cout << "Source IP: " << sourceIP << "\n";
    std::cout << "Destination IP: " << destinationIP << "\n";

    std::cout << "Fragment Offset: " << (fragment & 0x1FFF) * 8 << " bytes\n";
    std::cout << "More Fragment: " << ((fragment & 0x2000) ? "Yes" : "No") << "\n";

    // Skip fragmented IPv4 packets for now
    if((fragment & 0x3FFF) != 0){
        std::cout << "Fragmented IPv4 packet: Skipping transport parsing.\n";
        return;
    }

    std::size_t availabeLength = std::min(length, static_cast<std::size_t>(totalLength));
    const u_char* transportPacket = packet + headerLength;
    std::size_t transportLength = availabeLength - headerLength;

    switch (protocol){
        case 6:
            stats.tcp++;
            parseTCP(transportPacket, transportLength, sourceIP, destinationIP, stats.detection);
            break;
        case 17: 
            stats.udp++;
            parseUDP(transportPacket, transportLength);
            break;
        case 1:
            stats.icmp++;
            parseICMP(transportPacket, transportLength, false, sourceIP, destinationIP, stats.detection);
            break;
        default:
            break;
    }
}

void parseIPv6(const u_char* packet, std::size_t length, CaptureStats& stats){
    if(length < 40){
        std::cerr << "\nIncomplete IPv6 header.\n";
        return;
    }

    uint8_t version = packet[0] >> 4;
    if(version != 6){
        std::cerr << "\nInvalid IPv6 version.\n";
        return;
    }
    uint16_t payloadLeangth = readBE16(packet + 4);
    uint8_t nextHeader = packet[6];
    uint8_t hopLimit = packet[7];
    
    std::string sourceIP = formateIPv6(packet + 8);
    std::string destinationIP = formateIPv6(packet + 24);

    std::cout << "\nIPv6 Header\n";
    std::cout << "---------------\n";
    std::cout << "Version: " << static_cast<int>(version) << "\n";
    std::cout << "Header Length: 40 bytes\n";
    std::cout << "Payload Length: " << payloadLeangth << " bytes\n";
    std::cout << "Hop Limit: " << static_cast<int>(hopLimit) << "\n"; 
    std::cout << "Next Header: " << getProtocolName(nextHeader) << "\n";
    std::cout << "Source IP: " << sourceIP << "\n";
    std::cout << "Destination IP: " << destinationIP << "\n";

    std::size_t transportLength = std::min(length - 40, static_cast<std::size_t>(payloadLeangth));
    const u_char* transportPacket = packet + 40;

    switch (nextHeader){
        case 6:
            stats.tcp++;
            parseTCP(transportPacket, transportLength, sourceIP, destinationIP, stats.detection);
            break;
        case 17:
            stats.udp++;
            parseUDP(transportPacket, transportLength);
            break;
        case 58:
            stats.icmp6++;
            parseICMP(transportPacket, transportLength, true, sourceIP, destinationIP, stats.detection);
            break;
        default:
            break;
    }
}

void parseARP(const u_char* packet, std::size_t length, CaptureStats& stats){
    if(length < 8){
        std::cerr << "\nIncomplete ARP header.\n";
        return;
    }
    
    uint16_t hardwareType = readBE16(packet);
    uint16_t protocolType = readBE16(packet + 2);
    
    uint16_t operation = readBE16(packet + 6);
    // Sender IP n MAC
    std::string senderMAC = formateMac(packet + 8);
    std::string senderIP = formateIPv4(packet + 14);

    // Checking if full ARP packet is present or not
    if(length < 28){
        std::cerr << "\nIncomplete ARP packet.\n";
        return;
    }
    // Target IP n MAC
    std::string targetMAC = formateMac(packet + 18);
    std::string targetIP = formateIPv4(packet + 24);

    if(hardwareType != 1 || protocolType != 0x0800 || packet[4] != 6 || packet[5] != 4){
        std::cout << "\nUnsupported ARP formate.\n";
        return;
    }
    
    if(length < 28){
        std::cout << "\nIncomplete ARP packet.\n";
        return;
    }
    
    std::cout << "\nARP Header\n";
    std::cout << "------------\n";
    
    std::cout << "Operation: " << (operation == 1 ? "Request" : operation == 2 ? "Reply" : "Unknown") << "\n";
    
    std::cout << "Sender MAC: " << senderMAC << "\n";
    std::cout << "Sender IP: " << senderIP << "\n";
    std::cout << "Target MAC: " << targetMAC << "\n";
    std::cout << "Target IP: " << targetIP << "\n";

    // Detection Engine
    if(operation == 1 || operation == 2){
        detectARPChange(senderIP, senderMAC, stats.detection);
    }
}

void parseEthernet(const u_char* packet, std::size_t length, CaptureStats& stats){
    if(length < 14){
        std::cerr << "\nIncomplete Ethernet header.\n";
        return;
    }
    
    std::string destinationMac = formateMac(packet);
    std::string sourceMac = formateMac(packet + 6);
    uint16_t etherType = readBE16(packet + 12);
    
    std::cout << "\nEthernet Header\n";
    std::cout << "---------------------\n";
    std::cout << "Source Mac: " << sourceMac << "\n";
    std::cout << "Destination Mac: " << destinationMac << "\n";

    switch (etherType){
        case 0x0800:
            stats.ipv4++;
            std::cout << "Protocol: IPv4\n";
            parseIPv4(packet +14, length - 14, stats);
            break;
        case 0x0806:
            stats.arp++;
            std::cout << "Protocol: ARP\n";
            parseARP(packet + 14, length - 14, stats); 
            break;
        case 0x86DD:
            stats.ipv6++;
            std::cout << "Protocol: IPv6\n";
            parseIPv6(packet + 14, length - 14, stats);
            break;
        case 0x8100:
        case 0x88A8:
            stats.other++;
            std::cout << "VLAN: not supported yet\n";
            break;
        default:
            stats.other++;
            std::cout << "Protocol: Unsupported\n";
            break;
    }
}

void printCaptureStats(const CaptureStats& stats){
    double averageSize = 0.0;
    if (stats.packetCount != 0){
        averageSize = static_cast<double>(stats.totalOriginalBytes)/stats.packetCount;
    }

    // Packet capture statistics
    std::cout << "\nCapture Statistics\n";
    std::cout << "-------------------\n";
    
    std::cout << "Total Packets: " << stats.packetCount << "\n";
    std::cout << "Original Bytes: " << stats.totalOriginalBytes << "\n";
    std::cout << "Captured Bytes: " << stats.totalBytes << "\n";
    std::cout << "Truncated Packets: " << stats.truncatedPackets << "\n";
    
    std::cout<< "Average Original Packet Size: " << std::fixed << std::setprecision(2) << averageSize << " bytes\n";

    // Network-Layer statistics
    std::cout << "\nNetwork Layer Statistics\n";
    std::cout << "-------------------------\n";

    std::cout << "IPv4: " << stats.ipv4 << "\n";
    std::cout << "IPv6: " << stats.ipv6 << "\n";
    std::cout << "ARP: " << stats.arp << "\n";
    std::cout << "Other: " << stats.other << "\n";

    // Protocol statistics
    std::cout << "\nProtocol Statistics\n";
    std::cout << "-----------------------\n";

    std::cout << "TCP: " << stats.tcp << "\n";
    std::cout << "UDP: " << stats.udp << "\n";
    std::cout << "ICMP: " << stats.icmp << "\n";
    std::cout << "ICMP6: " << stats.icmp6 << "\n";

    // Detection statistics
    const DetectionState& detection = stats.detection;
    std::cout << "\nDetection Statistics\n";
    std::cout << "------------------------\n";

    std::cout << "ARP Alerts: " << detection.arpAlerts << "\n";
    std::cout << "Port Activity Alerts: " << detection.portAlerts << "\n";
    std::cout << "SYN Alerts: " << detection.synAlerts << "\n";
    std::cout << "ICMP Alerts: " << detection.icmpAlerts << "\n";

    unsigned long long totalAlerts = detection.arpAlerts + detection.portAlerts + detection.synAlerts + detection.icmpAlerts;
    
    std::cout << "Total Alerts: " << totalAlerts << "\n";

    printARPTable(stats.detection);
}

void printPcapStats(pcap_t *handle){
    struct pcap_stat stats{};
    
    if(pcap_stats(handle, &stats)){
        std::cerr << "\nUnable to retrieve pcap stats: " << pcap_geterr(handle) << "\n";
        return;
    }

    std::cout << "\nPCAP Statistics\n";
    std::cout << "-----------------\n";
    std::cout << "Packet Received: " << stats.ps_recv << "\n";
    std::cout << "Capture Buffer Drop: " << stats.ps_drop << "\n";
    std::cout << "Interface Drops: " << stats.ps_ifdrop << "\n";
}

bool applyFilter(pcap_t *handle, const std::string& filterExpression){
    // if expression is empty = means no filter
    if(filterExpression.empty()){
        return true;
    }
    
    struct bpf_program filter{};
    // compile filter expression
    if(pcap_compile(handle, &filter, filterExpression.c_str(), 1, PCAP_NETMASK_UNKNOWN) < 0){
        std::cerr << "\nFilter compilation failed: " << pcap_geterr(handle) << "\n";
        return false;
    }
    
    // apply compiled filter
    int result = pcap_setfilter(handle, &filter);
    // release compiled filter resources
    pcap_freecode(&filter);
    
    if(result < 0){
        std::cerr << "Unable to apply filter: " << pcap_geterr(handle) << "\n";
        return false;
    }
    
    std::cout << "Active BPF Filter: " << filterExpression << "\n";
    return true;
}

void printTimestamp(const pcap_pkthdr& metadata){
    std::time_t seconds = metadata.ts.tv_sec;
    std::tm localTime{};
    
    if(localtime_r(&seconds, &localTime) == nullptr){
        std::cerr << "\nTimestamp conversion failed.\n";
        return;
    }

    auto oldFlag = std::cout.flags();
    char oldFill = std::cout.fill();
    
    std::cout << "Timestamp: " << std::put_time(&localTime, "%Y-%m-%d %H:%M:%S") << '.' << std::dec << std::setw(6) << std::setfill('0') << metadata.ts.tv_usec << ' ' << std::put_time(&localTime, "%z") << "\n";
    
    std::cout.flags(oldFlag);
    std::cout.fill(oldFill);
}

pcap_t* capture(const interfaceInfo& selectedInterface, const packetInfo& PacketInfo){
    // local wroteable error buffer
    char captureErrbuf[PCAP_ERRBUF_SIZE] = {};

    std::cout << "\nOpening Capture Session.........\n";

    // Opening capture handle
    pcap_t* handle = pcap_open_live(
        selectedInterface.name.c_str(),
        PacketInfo.SNAPLEN,
        PacketInfo.PROMISCUOUS_MODE,
        PacketInfo.READ_TIMEOUT_MS,
        captureErrbuf
    );

    // validate capture handle
    if(handle == nullptr){
        std::cout << "\nCapture initialization failed: " << captureErrbuf << "\n";
        return nullptr;
    }
    if(captureErrbuf[0] != '\0'){
        std::cout << "\nCapture Warning: " <<captureErrbuf << "\n";
    }

    std::cout << "\nCapture session is opened successfully.\n";

    // Identifying datalink type
    int linkType = pcap_datalink(handle);
    // validating the datalink type
    if(linkType < 0){
        std::cerr << "Unable to identify datalink type.\n";
        pcap_close(handle);
        return nullptr;
    }
    const char* linkName = pcap_datalink_val_to_name(linkType);
    const char* linkDescription = pcap_datalink_val_to_description(linkType);

    std::cout << "Link Type: " << ((linkName != nullptr) ? linkName : "Unknown") << "\n";
    std::cout << "Link Description: " << ((linkDescription != nullptr) ? linkDescription : "Unavailable") << "\n";

    int actualSnaplen = pcap_snapshot(handle);
    std::cout << "Snapshot length: " << actualSnaplen << " bytes\n";

    return handle;
    
}

void printHexaDump(const u_char* packet, bpf_u_int32 capturedLength, std::size_t bytes_per_line = 16){

    if(bytes_per_line!= 8 && bytes_per_line != 16 && bytes_per_line != 32){
        std::cerr << "\nInvalid hexdump width.\n";
        return;
    }
    if(packet == nullptr && capturedLength != 0){
        std::cerr << "\nInvalid packet data.\n";
        return;
    }
    auto oldFlag = std::cout.flags();
    char oldFill = std::cout.fill();

    // store ascii character for one row
    std::string ascii;

    std::cout << "\nRaw packet data.\n";

    for(std::size_t i = 0; i < capturedLength; ++i){

        // print bytes offset at the begining of each line
        if (i % bytes_per_line == 0){
            std::cout << std::hex << std::setw(4) << std::setfill('0') << i << " ";
        }

        // print current packet hexadecimal representation
        std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(packet[i]) << " ";

        // store ascii representation
        if(packet[i] >=32 && packet[i] <= 126){
            ascii.push_back(static_cast<char>(packet[i]));
        }
        else {
            ascii.push_back('.');
        }

        // when 1 row is complete
        if((i + 1) % bytes_per_line == 0){
            std::cout << " |" << ascii << "|\n";
            ascii.clear();
        }
    }

    // handeling the last captured row
    std::size_t remaining = capturedLength % bytes_per_line;

    if (remaining != 0){
        // align ascii column
        for (std::size_t i = remaining; i < bytes_per_line; ++i){
            std::cout << "   ";
        }
        std::cout << "|" << ascii << "|\n";
    }

    // Restore original stream formating 
    std::cout.flags(oldFlag);
    std::cout.fill(oldFill);
}

bool capturePacket(pcap_t* handle){
    if(handle == nullptr){
        std::cerr << "\nInvalid packet capture handle.\n";
        return false;
    }
    
    struct pcap_pkthdr* header = nullptr;
    const u_char* packet = nullptr;
    std::cout << "Waitig for the 1st packet.....\n";

    while (true){
        int status = pcap_next_ex(handle, &header, &packet);

        // no packet is delivered during buffer timeout.
        if(status == 0){
            continue;
        }

        // capture error
        if(status == PCAP_ERROR){
            std::cerr << "\nPacket capture failed: " << pcap_geterr(handle) << "\n";
            return false;
        }

        // capture ended or intererupted
        if(status == PCAP_ERROR_BREAK){
            std::cout << "\nCapture ended.\n";
            return false;
        }

        // verify successful packet retrieval
        if(status != 1 || header == nullptr || packet == nullptr){
            std::cerr << "\nUnexpected capture result.\n";
            return false;
        }

        break;
    }

    CapturedPacket captured;
    captured.metadata = *header;
    captured.data.assign(packet, packet +captured.metadata.caplen);
    
    // Display packet metadata
    std::cout << "\n[PACKET #1]\n";
    std::cout << "---------------------------\n";
    // Display Timestamp
    printTimestamp(captured.metadata);

    std::cout << "Original Length: " << captured.metadata.len << " bytes\n";
    std::cout << "Captured Length: " <<captured.metadata.caplen << " bytes\n";
    std::cout << "Truncated: " << ((captured.metadata.caplen < captured.metadata.len) ? (captured.metadata.len -captured.metadata.caplen) : 0) << "\n";
    std::cout << "Capture completeness: " <<std::fixed << std::setprecision(2) << ((captured.metadata.caplen < captured.metadata.len) ? ((static_cast<double>((captured.metadata.caplen)) / captured.metadata.len) * 100.00): 100.00) << "%\n";

    // Display only the available bytes.
    printHexaDump(captured.data.data(),captured.metadata.caplen, 16);

    return true;
}

void packetHandler(u_char* user, const pcap_pkthdr* header, const u_char* packet){
    CaptureStats* stats = reinterpret_cast<CaptureStats*>(user);
    stats->packetCount++;
    stats->totalBytes += header->caplen;
    stats->totalOriginalBytes += header->len;

    if (header->caplen < header->len){
        stats->truncatedPackets++;
    }
    
    
    std::cout <<"\n[Packet #" << stats->packetCount << "]\n";
    std::cout << "----------------------------\n";

    printTimestamp(*header);
    std::cout << "Original Length: " << header->len << " bytes.\n";
    std::cout << "Captured Length: " << header->caplen << " bytes.\n";
    std::cout << "Truncated Length: " << ((header->caplen < header->len) ? (header->len - header->caplen) : 0) << "\n";

    parseEthernet(packet, header->caplen, *stats);
    printHexaDump(packet, header->caplen, 16);

}

#endif