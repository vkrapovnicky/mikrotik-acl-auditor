# =============================================================================
# REALISTIC SECURE (reference) MikroTik configuration (export, RouterOS 7)
# Эталон: Default Deny, управление только из MGMT, stateful-правила,
# закрытый DNS наружу, явный drop в конце каждой цепочки.
# =============================================================================

/interface bridge
add name=bridge-LAN

/interface list
add name=LAN members=bridge-LAN
add name=MGMT members=ether1
add name=WAN members=ether5

/ip address
add address=192.168.100.1/24 interface=ether1
add address=10.10.0.1/24 interface=bridge-LAN

/ip firewall address-list
add address=192.168.100.10 list=MGMT_SOURCES comment="management workstation"
add address=10.10.0.50 list=DNS_CLIENTS comment="internal resolver"
add address=185.199.108.153 list=TRUSTED_CLIENTS comment="internal web server client"

/ip firewall filter
add action=accept chain=input connection-state=established,related
add action=accept chain=input connection-state=new in-interface-list=MGMT \
    src-address-list=MGMT_SOURCES dst-port=22 protocol=tcp \
    comment="SSH from management VLAN"
add action=accept chain=input connection-state=new in-interface-list=MGMT \
    src-address-list=MGMT_SOURCES dst-port=8291 protocol=tcp \
    comment="Winbox from management VLAN"
add action=accept chain=input connection-state=new in-interface-list=MGMT \
    src-address-list=MGMT_SOURCES dst-port=8728,8729 protocol=tcp \
    comment="RouterOS API from management VLAN"
add action=accept chain=input protocol=icmp in-interface-list=LAN
add action=drop chain=input connection-state=invalid
add action=drop chain=input comment="Default deny input"
add action=accept chain=forward connection-state=established,related
add action=accept chain=forward connection-state=new in-interface-list=LAN \
    src-address-list=TRUSTED_CLIENTS dst-port=80,443 protocol=tcp \
    comment="Web to internal server"
add action=drop chain=forward comment="Default deny forward"
add action=accept chain=output connection-state=established,related
add action=accept chain=output protocol=icmp
add action=accept chain=output dst-address-list=DNS_CLIENTS dst-port=53 \
    protocol=tcp,udp comment="DNS to resolvers"
add action=drop chain=output comment="Default deny output"
