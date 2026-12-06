#include <iostream>
#include <pcap.h>
#include <vector>
#include <string>
#include <sstream>

int main(){

    std::cout << "NIDS engine initiallizing....\n";
    std::cout << "Libcap Version:" << pcap_lib_version() << "\n\n";

    // Pointer to the first network interface
    pcap_if_t *alldevs = nullptr;                           // initiallizing a "alldevs" pointer with null address.

    // buffer for storing error message
    char errbuf[PCAP_ERRBUF_SIZE] = {};                     // allocating memory for error if occurs 

    // discover available network interfaces
    int result = pcap_findalldevs(&alldevs, errbuf);     
#include <limits>   // store address of network interface in 'alldevs' and error in 'errbuf'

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

    int count = 1;

    // declaring a vector to store interfaces
    std::vector<std::string>interfaces ;


    // traverse the linked list (Traversal Loop)
    for (pcap_if_t *device = alldevs; device != nullptr; device = device->next){    // loop runs and store the name of devices in 'devices' untill device has become the nullptr.
        std::cout << count << ". " << device->name << "\n";
        std::cout <<"\t\tDescription:\t" << (device->description != nullptr ? device->description : "Description Unavailable") << "\n";
        std::cout << "\t\tFlags\t:\t" << device->flags << "\n";
        std::cout << "\t\tLoopback:\t" << ((device->flags & PCAP_IF_LOOPBACK) != 0 ? "Yes" : "No") << "\n";
        std::cout << "\t\tUp\t:\t" << ((device->flags & PCAP_IF_UP) != 0 ? "Yes" : "No") << "\n";
        std::cout << "\t\tRunning\t:\t" << ((device->flags & PCAP_IF_RUNNING) != 0 ? "Yes" : "No") << "\n";
        std::cout << "\t\tWireless:\t" << ((device->flags & PCAP_IF_WIRELESS) != 0 ? "Yes" : "No") << "\n\n";
        count ++;

        // adding interface name to vector array
        interfaces.push_back(device->name);
    }

    std::cout <<"Total number of interfaces:\t" << count - 1 << "\n";

    // Release all dynamically allocated memory 
    pcap_freealldevs(alldevs);                                // release the memory allocated to alldevs
    alldevs = nullptr;                                        // this prevent the particular pointer to retaining an address to freed memory

    // Asking User to select interface
    std::string input;
    int choice = 0;
    
    while(true){
        std::cout << "Select an interface (1-" << interfaces.size() << "): ";
        // read the entire input line
        if(!std::getline(std::cin, input)){
            std::cerr << "\nInput terminated.\n";
            return 1;
        }
        // convert the string in an input stream
        std::istringstream parser(input);

        char extra;
        // validate inteager formate and selection range.
        if(!(parser >> choice) || (parser >> extra) || (choice < 1) || (static_cast<std::size_t>(choice) >interfaces.size())){
            std::cerr << "\nInvalid selection. Try again.\n";
            continue;
        }
        break;
    }

    const std::string selectedInterface = interfaces.at(choice - 1);
    std::cout << "\nSelected Interface: " << selectedInterface << "\n";

    return 0;
}