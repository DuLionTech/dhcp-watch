# DCHP Packet Watch
An exploration into capturing DHCP exchanges using Rust... Until one realizes Ethernet switches...

I thought I had an excellent idea: Learn more about the DHCP protocol, and build a utility for capturing the IP address
assigned to a device at startup. While this could be accomplished using Wireshark, there is something about coding up
a simple application that enhances the learning experience. Therefore, I dug up a few libraries that capture network
traffic, and worked through parsing Ethernet packets down to their UDP and DHCP details.

Once I got some workable code put together, and started looking at the packet details, I quickly realized I was only
seeing broadcast activity. The traffic from the router back to the device was not showing up. It took a bit, but then
I realized that the switch I was connected to was directing the unicast traffic away from my computer. That is a great
feature on a network, as it reduces network congestion, but ultimately I can only see broadcast traffic and traffic
directed to my computer's MAC or IP addresses.

Still, this is something to keep around, as it might be a helpful starting point for sometime in the future.