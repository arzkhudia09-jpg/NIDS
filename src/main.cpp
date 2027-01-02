#include <iostream>
#include <limits>
#include "../include/structures.h"
#include "../include/function.h"
#include "../tests/testFunction.h"
#include <signal.h>

pcap_t *activeHandle = nullptr;

void stopCapture(int){
    if (activeHandle != nullptr){
        pcap_breakloop(activeHandle);
    }
}

int main(){

    // =================================
    // Test function
    testARPDetection();
    testNetworkDetection();
    return 0;
    // =================================

    std::cout << "NIDS engine initiallizing....\n";
    std::cout << "Libcap Version:" << pcap_lib_version() << "\n\n";

    // Pointer to the first network interface
    pcap_if_t *alldevs = nullptr; // initiallizing a "alldevs" pointer with null address.

    // buffer for storing error message
    char errbuf[PCAP_ERRBUF_SIZE] = {}; // allocating memory for error if occurs

    // discover available network interfaces
    int result = pcap_findalldevs(&alldevs, errbuf); // store address of network interface in 'alldevs' and error in 'errbuf'

    if (result == -1)
    {
        std::cerr << "Interface Discovery Failed: " << errbuf << "\n";
        return 1;
    }
    if (alldevs == nullptr)
    {
        std::cout << "No Network Interface Found. \n";
        return 0;
    }

    std::cout << "Available Network Interfaces:\n"
            << "-----------------------------\n";

    // int count = 1;

    // declaring a vector to store interfaces

    interfaceInfo info;
    std::vector<interfaceInfo> interfaces;

    // traverse the linked list (Traversal Loop)
    for (pcap_if_t *device = alldevs; device != nullptr; device = device->next){ 
        // loop runs and store the name of devices in 'devices' untill device has become the nullptr.
        std::cout << std::size(interfaces) + 1 << ". " << device->name << "\n";
        std::cout << "\t\tDescription:\t" << (device->description != nullptr ? device->description : "Description Unavailable") << "\n";
        std::cout << "\t\tFlags\t:\t" << device->flags << "\n";
        std::cout << "\t\tLoopback:\t" << ((device->flags & PCAP_IF_LOOPBACK) != 0 ? "Yes" : "No") << "\n";
        std::cout << "\t\tUp\t:\t" << ((device->flags & PCAP_IF_UP) != 0 ? "Yes" : "No") << "\n";
        std::cout << "\t\tRunning\t:\t" << ((device->flags & PCAP_IF_RUNNING) != 0 ? "Yes" : "No") << "\n";
        std::cout << "\t\tWireless:\t" << ((device->flags & PCAP_IF_WIRELESS) != 0 ? "Yes" : "No") << "\n\n";
        // count ++;

        info.name = device->name;
        info.description = (device->description != nullptr ? device->description : "Description Unavailable");
        info.flag = device->flags;
        // adding interface name to vector array
        interfaces.push_back(info);
    }

    std::cout << "Total number of interfaces:\t" << std::size(interfaces) << "\n";

    // Release all dynamically allocated memory
    pcap_freealldevs(alldevs); // release the memory allocated to alldevs
    alldevs = nullptr;         // this prevent the particular pointer to retaining an address to freed memory

    // Asking User to select interface
    std::string input;
    int choice = 0;

    while (true){
        std::cout << "Select an interface (1-" << interfaces.size() << ")\nOR press 'q' / 'Q' to exit NIDS: ";
        // read the entire input line
        if (!std::getline(std::cin, input)){
            std::cerr << "\nInput terminated.\n";
            return 1;
        }
        // exit if want
        if (input == "q" || input == "Q"){
            std::cout << "\nExiting NIDS.........\n";
            return 0;
        }
        // convert the string in an input stream
        std::istringstream parser(input);

        char extra;
        // validate inteager formate and selection range.
        if (!(parser >> choice) || (parser >> extra) || (choice < 1) || (static_cast<std::size_t>(choice) > interfaces.size())){
            std::cerr << "\nInvalid selection. Try again.\n";
            continue;
        }
        std::string confirm;
        std::cout << "Confirm selection (y/n): ";
        if (!std::getline(std::cin, confirm)){
            return 1;
        }
        if (confirm == "y" || confirm == "Y"){
            break;
        }
        else if (confirm == "n" || confirm == "N"){
            continue;
        }
        else{
            std::cerr << "Invalid confirmation.\n";
            return 1;
        }
        break;
    }

    const interfaceInfo &selectedInterface = interfaces.at(choice - 1);
    std::cout << "\nSelected Interface: " << selectedInterface.name << "\n";

    // Implimenting packet capture session
    packetInfo PacketInfo{};

    /////////////////////////////////////
    std::string snapInput;
    int snaplen = 0;

    // validate snapshot length
    while (true){
        std::cout << "Enter SNAPLEN (64-262144): ";
        if (!std::getline(std::cin, snapInput)){
            std::cerr << "Not a valid snap length";
            return 1;
        }
        std::istringstream parser(snapInput);
        char extra;

        // validate inteager formate and selection range.
        if (!(parser >> snaplen) || (parser >> extra) || (snaplen < 64) || (snaplen > 262144)){
            std::cerr << "\nInvalid snapshot length. Try again.\n";
            continue;
        }
        break;
    }
    /////////////////////////////////////

    PacketInfo.SNAPLEN = snaplen;
    PacketInfo.PROMISCUOUS_MODE = 0;
    PacketInfo.READ_TIMEOUT_MS = 1000;

    ////////////////////////////////////
    std::string pktCountInput;
    int packetCount = 0;

    // validate snapshot length
    while (true){
        std::cout << "Enter packet limit (1-20 or -1 for unlimited): ";
        if (!std::getline(std::cin, pktCountInput)){
            std::cerr << "Not a valid snap length";
            return 1;
        }
        std::istringstream parser(pktCountInput);
        char extra;

        // validate inteager formate and selection range.
        if (!(parser >> packetCount) || (parser >> extra) || (packetCount == 0) || (packetCount < -1) || (packetCount > 20)){
            std::cerr << "\nInvalid packet capture count. Try again.\n";
            continue;
        }
        break;
    }
    ////////////////////////////////////

    std::string filterExpression;
    std::cout << "\n\nAvailable BPF Filter Examples:\n"
            << "--------------------------------\n"
            << "Protocols : tcp, udp, icmp, icmp6, arp, ip, ip6\n"
            << "Ports     : port 80, tcp port 443, udp port 53\n"
            << "Hosts     : host 127.0.0.1\n"
            << "Networks  : net 192.168.1.0/24\n"
            << "Operators : and, or, not\n"
            << "Combined  : tcp and port 80\n"
            << "Empty     : Capture all packets\n\n";

    std::cout << "Enter BPF Filter: ";

    if (!std::getline(std::cin, filterExpression)){
        return 1;
    }

    // open capture handle
    pcap_t *handle = capture(selectedInterface, PacketInfo);
    if (handle == nullptr){
        return 1;
    }

    // apply BPF filter
    if (!applyFilter(handle, filterExpression)){
        pcap_close(handle);
        return 1;
    }

    if (pcap_datalink(handle) != DLT_EN10MB){
        std::cerr << "Unsupported Datalink type.\n";
        pcap_close(handle);
        return 1;
    }

    // capturing first packet
    activeHandle = handle;
    struct sigaction action{};

    action.sa_handler = stopCapture;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;

    if (sigaction(SIGINT, &action, nullptr) == -1){
        std::cerr << "Signal setup failed.\n";
        activeHandle = nullptr;
        pcap_close(handle);
        return 1;
    }

    CaptureStats stats{};

    std::cout << "Starting packet capture.....\n";
    int status = pcap_loop(handle, packetCount, packetHandler, reinterpret_cast<u_char *>(&stats));

    if (status == PCAP_ERROR){
        std::cerr << "Capture failed: " << pcap_geterr(handle) << "\n";
    }

    printCaptureStats(stats);
    printPcapStats(handle);

    activeHandle = nullptr;
    pcap_close(handle);
    handle = nullptr;
    std::cout << "\nCapture Session Closed.\n";

    return status == PCAP_ERROR ? 1 : 0;
}