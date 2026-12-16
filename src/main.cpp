#include <iostream>
// #include <pcap.h>
// #include <vector>
// #include <string>
#include <sstream>
#include <limits>
// #include <iomanip>  
#include <cstddef>
// #include <ctime>
#include "../include/structures.h"
#include "../include/function.h"

// struct interfaceInfo {
//     std::string name;
//     std::string description;
//     bpf_u_int32 flag;
// };

// struct packetInfo {
//     int SNAPLEN = 262144;
//     int PROMISCUOUS_MODE = 0;
//     int READ_TIMEOUT_MS = 1000;
// };

// struct CapturedPacket {
//     pcap_pkthdr metadata{};
//     std::vector<u_char> data;
// };

// struct CaptureStats {
//     unsigned long long packetCount = 0;
//     unsigned long long totalBytes = 0;
// };

// void printTimestamp(const pcap_pkthdr& metadata){
//     std::time_t seconds = metadata.ts.tv_sec;
//     std::tm localTime{};
    
//     if(localtime_r(&seconds, &localTime) == nullptr){
//         std::cerr << "Timestamp conversion failed.\n";
//         return;
//     }

//     auto oldFlag = std::cout.flags();
//     char oldFill = std::cout.fill();
    
//     std::cout << "Timestamp: " << std::put_time(&localTime, "%Y-%m-%d %H:%M:%S") << '.' << std::dec << std::setw(6) << std::setfill('0') << metadata.ts.tv_usec << ' ' << std::put_time(&localTime, "%z") << "\n";
    
//     std::cout.flags(oldFlag);
//     std::cout.fill(oldFill);
// }

// pcap_t* capture(const interfaceInfo& selectedInterface, const packetInfo& PacketInfo){
//     // local wroteable error buffer
//     char captureErrbuf[PCAP_ERRBUF_SIZE] = {};

//     std::cout << "\nOpening Capture Session.........\n";

//     // Opening capture handle
//     pcap_t* handle = pcap_open_live(
//         selectedInterface.name.c_str(),
//         PacketInfo.SNAPLEN,
//         PacketInfo.PROMISCUOUS_MODE,
//         PacketInfo.READ_TIMEOUT_MS,
//         captureErrbuf
//     );

//     // validate capture handle
//     if(handle == nullptr){
//         std::cout << "Capture initialization failed: " << captureErrbuf << "\n";
//         return nullptr;
//     }
//     if(captureErrbuf[0] != '\0'){
//         std::cout << "Capture Warning: " <<captureErrbuf << "\n";
//     }

//     std::cout << "Capture session is opened successfully.\n";

//     // Identifying datalink type
//     int linkType = pcap_datalink(handle);
//     // validating the datalink type
//     if(linkType < 0){
//         std::cerr << "Unable to identify datalink type.\n";
//         pcap_close(handle);
//         return nullptr;
//     }
//     const char* linkName = pcap_datalink_val_to_name(linkType);
//     const char* linkDescription = pcap_datalink_val_to_description(linkType);

//     std::cout << "Link Type: " << ((linkName != nullptr) ? linkName : "Unknown") << "\n";
//     std::cout << "Link Description: " << ((linkDescription != nullptr) ? linkDescription : "Unavailable") << "\n";

//     int actualSnaplen = pcap_snapshot(handle);
//     std::cout << "Snapshot length: " << actualSnaplen << "bytes\n";

//     return handle;
    
// }

// void printHexaDump(const u_char* packet, bpf_u_int32 capturedLength, std::size_t bytes_per_line = 16){

//     if(bytes_per_line!= 8 && bytes_per_line != 16 && bytes_per_line != 32){
//         std::cerr << "Invalid hexdump width.\n";
//         return;
//     }
//     if(packet == nullptr && capturedLength != 0){
//         std::cerr << "Invalid packet data.\n";
//     }
//     auto oldFlag = std::cout.flags();
//     char oldFill = std::cout.fill();

//     // store ascii character for one row
//     std::string ascii;

//     std::cout << "\nRaw packet data.\n";

//     for(std::size_t i = 0; i < capturedLength; ++i){

//         // print bytes offset at the begining of each line
//         if (i % bytes_per_line == 0){
//             std::cout << std::hex << std::setw(4) << std::setfill('0') << i << " ";
//         }

//         // print current packet hexadecimal representation
//         std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(packet[i]) << " ";

//         // store ascii representation
//         if(packet[i] >=32 && packet[i] <= 126){
//             ascii.push_back(static_cast<char>(packet[i]));
//         }
//         else {
//             ascii.push_back('.');
//         }

//         // when 1 row is complete
//         if((i + 1) % bytes_per_line == 0){
//             std::cout << " |" << ascii << "|\n";
//             ascii.clear();
//         }
//     }

//     // handeling the last captured row
//     std::size_t remaining = capturedLength % bytes_per_line;

//     if (remaining != 0){
//         // align ascii column
//         for (std::size_t i = remaining; i < bytes_per_line; ++i){
//             std::cout << "   ";
//         }
//         std::cout << "|" << ascii << "|\n";
//     }

//     // Restore original stream formating 
//     std::cout.flags(oldFlag);
//     std::cout.fill(oldFill);
// }

// bool capturePacket(pcap_t* handle){
//     if(handle == nullptr){
//         std::cerr << "Invalid";
//         return false;
//     }
    
//     struct pcap_pkthdr* header = nullptr;
//     const u_char* packet = nullptr;
//     std::cout << "Waitig for the 1st packet.....\n";

//     while (true){
//         int status = pcap_next_ex(handle, &header, &packet);

//         // no packet is delivered during buffer timeout.
//         if(status == 0){
//             continue;
//         }

//         // capture error
//         if(status == PCAP_ERROR){
//             std::cerr << "Packet capture failed: " << pcap_geterr(handle) << "\n";
//             return false;
//         }

//         // capture ended or intererupted
//         if(status == PCAP_ERROR_BREAK){
//             std::cout << "Capture ended.\n";
//             return false;
//         }

//         // verify successful packet retrieval
//         if(status != 1 || header == nullptr || packet == nullptr){
//             std::cerr << "Unexpected capture result.\n";
//             return false;
//         }

//         break;
//     }

//     CapturedPacket captured;
//     captured.metadata = *header;
//     captured.data.assign(packet, packet +captured.metadata.caplen);
    
//     // Display packet metadata
//     std::cout << "\n[PACKET #1]\n";
//     std::cout << "---------------------------\n";
//     // Display Timestamp
//     printTimestamp(captured.metadata);

//     std::cout << "Original Length: " << captured.metadata.len << " bytes\n";
//     std::cout << "Captured Length: " <<captured.metadata.caplen << " bytes\n";
//     std::cout << "Truncated: " << ((captured.metadata.caplen < captured.metadata.len) ? (captured.metadata.len -captured.metadata.caplen) : 0) << "\n";
//     std::cout << "Capture completeness: " <<std::fixed << std::setprecision(2) << ((captured.metadata.caplen < captured.metadata.len) ? ((static_cast<double>((captured.metadata.caplen)) / captured.metadata.len) * 100.00): 100.00) << "%\n";

//     // Display only the available bytes.
//     printHexaDump(captured.data.data(),captured.metadata.caplen, 16);

//     return true;
// }

int main(){

    std::cout << "NIDS engine initiallizing....\n";
    std::cout << "Libcap Version:" << pcap_lib_version() << "\n\n";

    // Pointer to the first network interface
    pcap_if_t *alldevs = nullptr;                           // initiallizing a "alldevs" pointer with null address.

    // buffer for storing error message
    char errbuf[PCAP_ERRBUF_SIZE] = {};                     // allocating memory for error if occurs 

    // discover available network interfaces
    int result = pcap_findalldevs(&alldevs, errbuf);        // store address of network interface in 'alldevs' and error in 'errbuf'

    if (result == -1){
        std::cerr << "Interface Discovery Failed: " << errbuf << "\n";
        return 1;                                           
    }
    if (alldevs == nullptr){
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
    for (pcap_if_t *device = alldevs; device != nullptr; device = device->next){    // loop runs and store the name of devices in 'devices' untill device has become the nullptr.
        std::cout << std::size(interfaces) + 1 << ". " << device->name << "\n";
        std::cout <<"\t\tDescription:\t" << (device->description != nullptr ? device->description : "Description Unavailable") << "\n";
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

    std::cout <<"Total number of interfaces:\t" << std::size(interfaces)<< "\n";

    // Release all dynamically allocated memory 
    pcap_freealldevs(alldevs);                                // release the memory allocated to alldevs
    alldevs = nullptr;                                        // this prevent the particular pointer to retaining an address to freed memory

    // Asking User to select interface
    std::string input;
    int choice = 0;
    
    while(true){
        std::cout << "Select an interface (1-" << interfaces.size() << ")\nOR press 'q' / 'Q' to exit NIDS: ";
        // read the entire input line
        if(!std::getline(std::cin, input)){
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
        if(!(parser >> choice) || (parser >> extra) || (choice < 1) || (static_cast<std::size_t>(choice) >interfaces.size())){
            std::cerr << "\nInvalid selection. Try again.\n";
            continue;
        }
        std::string confirm;
        std::cout << "Confirm selection (y/n): ";
        if(!std::getline(std::cin, confirm)){
            return 1;
        }
        if(confirm == "y" || confirm == "Y"){
            break;
        }
        else if(confirm == "n" || confirm == "N"){
            continue;
        }
        else{
            std::cerr << "Invalid confirmation.\n";
            return 1;
        }
        break;
    }

    const interfaceInfo& selectedInterface = interfaces.at(choice - 1);
    std::cout << "\nSelected Interface: " << selectedInterface.name << "\n";


// Implimenting packet capture session 
    packetInfo PacketInfo{};
    std::string snapInput;
    int snaplen = 0;

    // validate snapshot length
    while(true){
        std::cout << "Enter SNAPLEN (64-262144): ";
        if(!std::getline(std::cin, snapInput)){
            std::cerr << "Not a valid snap length";
            return 1;
        }std::cout << "Enter custom SNAPLEN: ";
        std::istringstream parser(snapInput);
        char extra;

        // validate inteager formate and selection range.
        if(!(parser >> snaplen) || (parser >> extra) || (snaplen < 64) || (snaplen > 262144)){
            std::cerr << "\nInvalid snapshot length. Try again.\n";
            continue;
        }
        break;
    }


    PacketInfo.SNAPLEN = snaplen;
    PacketInfo.PROMISCUOUS_MODE = 0;
    PacketInfo.READ_TIMEOUT_MS = 1000;

    // open capture handle
    pcap_t* handle = capture(selectedInterface, PacketInfo);
    if (handle == nullptr){
        return 1;
    }

    // capturing first packet
    bool capturefirst = capturePacket(handle);

    pcap_close(handle);
    handle = nullptr;
    std::cout << "\nCapture Session Closed.\n";

    return capturefirst ? 0 : 1;
}