#include <iostream>
#include <pcap.h>
#include <vector>
#include <string>
#include <sstream>
#include <limits>

struct  interfaceInfo{
        std::string name;
        std::string description;
        bpf_u_int32 flag;
};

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
    struct  interfaceInfo{
        std::string name;
        std::string description;
        bpf_u_int32 flag;
    };
    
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
    constexpr int SNAPLEN = 262144;
    constexpr int PROMISCUOUS_MODE = 0;
    constexpr int READ_TIMEOUT_MS = 1000;
    char captureErrbuf[PCAP_ERRBUF_SIZE] = {};

    // open capture handle
    
    return 0;
}

pcap_t* capture(const interfaceInfo selectedInterface, int SNAPLEN, int PROMISCUOUS_MODE, int READ_TIMEOUT_MS, char captureErrbuf[PCAP_ERRBUF_SIZE]){
    std::cout << "\nOpening Capture Session.........\n";
    pcap_t* handle = pcap_open_live(
        selectedInterface.name.c_str(),
        SNAPLEN,
        PROMISCUOUS_MODE,
        READ_TIMEOUT_MS,
        captureErrbuf
    );

    if(handle == nullptr){
        std::cout << "Capture initialization failed: " << captureErrbuf << "\n";
        return NULL;
    }
    if(captureErrbuf[0] != '\0'){
        std::cout << "Capture Warning: " << captureErrbuf << "\n";
    }
    std::cout << "Capture session is opened successfully.\n";

    // Identifying datalink type
    int linkType = pcap_datalink(handle);
    const char* linkName = pcap_datalink_val_to_name(linkType);
    const char* linkDescription = pcap_datalink_val_to_description(linkType);

    std::cout << "Link Type: " << ((linkName != nullptr) ? linkName : "Unknown") << "\n";
    std::cout << "Link Description: " << ((linkDescription != nullptr) ? linkDescription : "Unavailable") << "\n";

    int actualSnaplen = pcap_snapshot(handle);
    std::cout << "Snapshot length: " << actualSnaplen << "bytes\n";

    pcap_close(handle);
    handle = nullptr;
    
}