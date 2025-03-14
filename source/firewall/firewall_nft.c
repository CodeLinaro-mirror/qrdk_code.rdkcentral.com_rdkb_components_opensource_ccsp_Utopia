/*
 * If not stated otherwise in this file or this component's Licenses.txt file the
 * following copyright and licenses apply:
 *
 * Copyright 2015 RDK Management
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
*/

/**********************************************************************
   Copyright [2014] [Cisco Systems, Inc.]

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
**********************************************************************/


/*
 ============================================================================

 Introduction to Firewall using nftables
 -------------------------------

 The firewall is based on nftables. It uses hooks - a place in the netfilter kernel
 framework where various modules can register call back functions to intercept and perform
 actions on a packet.

 The hooks used are
    - pre-routing
    - input
    - forward
    - output
    - postrouting

 ============================================================================
*/

#include <stdio.h>
#include <getopt.h>
#include <time.h>
#include "firewall.h"

// --------- Globals ---------

#define FW_DEBUG 1
#define INDENT_4 "    "
#define INDENT_8 "        "
#define MAX_SYSCFG_ENTRIES 128
#define MAX_QUERY 256
#define MAX_NAMESPACE 64
#define MAX_IP4_SIZE 20
#define MAX_IP6_SIZE 64


int                   sysevent_fd = -1;
static char           *sysevent_name = "firewall";
token_t               sysevent_token;
static unsigned short sysevent_port;
static char           sysevent_ip[19];
const char* const     firewall_component_id = "ccsp.firewall";
static struct tm      local_now;
FILE                  *firewallfp = NULL;

static int isFirewallEnabled;
static int isWanServiceReady;
static int isNatEnabled;
static int isBridgeMode;
static int isNatReady;
static int isWanReady;

static char lan_ifname[50];          // name of the lan interface
static char lan_ipaddr[20];          // ipv4 address of the lan interface
static char lan_netmask[20];         // ipv4 netmask of the lan interface
static char lan_3_octets[20];        // first 3 octets of the lan ipv4 address
static char current_wan_ipaddr[20];  // ipv4 address of the wan interface
static char natip4[MAX_IP4_SIZE];
static char firewall_enabled[20];    // is the firewall enabled
static char bridge_mode[20];         // is system in bridging mode
static char wan_service_status[20];  // wan_service-status
static char nat_enabled[20];         // is nat enabled
static char firewall_level[20] = {0};// None, Low, Medium, High, or Custom
static char firewall_levelv6[20];    // None, High, or Custom

static int prepare_enabled_ipv4_firewall(const char *fw_file);
static int do_port_forwarding(const char *fw_file);
static int do_single_port_forwarding(const char *fw_file);
static int do_port_range_forwarding(const char *fw_file);
//static int do_prepare_port_range_triggers(FILE *filter_fp);

// --------- Functions ---------

#define LOG_BUFF_SIZE 512
void firewall_log( char* fmt, ...)
{
    time_t now_time;
    struct tm *lc_time;
    char buff[LOG_BUFF_SIZE] = "";
    va_list args;
    int time_size;

    if(firewallfp == NULL)
        return;

    va_start(args, fmt);
    time(&now_time);
    lc_time=localtime(&now_time);
    time_size = strftime(buff, LOG_BUFF_SIZE,"%y%m%d-%X ", lc_time);
    strncat(buff,fmt, (LOG_BUFF_SIZE - time_size -1));
    vfprintf(firewallfp, buff, args);
    va_end(args);
    return;
}

/*
 *  Procedure     : prepare_globals_from_configuration
 *  Purpose       : use syscfg and sysevent to prepare information such as
 *                  wan interface name, wan ip address, etc
 * Return Values  :
 *    0           : Success
 */
static int prepare_globals_from_configuration(void)
{
    errno_t  safec_rc  = -1;

    //FIREWALL_DEBUG("Entering prepare_globals_from_configuration\n");

    lan_ipaddr[0] = '\0';
    sysevent_get(sysevent_fd, sysevent_token, "current_lan_ipaddr", lan_ipaddr, sizeof(lan_ipaddr));

    memset(lan_netmask, 0, sizeof(lan_netmask));
    syscfg_get(NULL, "lan_netmask", lan_netmask, sizeof(lan_netmask));
    if (strcmp("255.255.255.0", lan_netmask) == 0 )
    {
       snprintf(lan_netmask, sizeof(lan_netmask), "%s", "24");
    }

    memset(lan_3_octets, 0, sizeof(lan_3_octets));
    // the first 3 octets of the lan ip address
    snprintf(lan_3_octets, sizeof(lan_3_octets), "%s", lan_ipaddr);
    char *p;
    for (p=lan_3_octets+strlen(lan_3_octets); p >= lan_3_octets; p--)
    {
       if (*p == '.')
       {
          *p = '\0';
          break;
       }
       else
       {
          *p = '\0';
       }
    }

    syscfg_get(NULL, "lan_ifname", lan_ifname, sizeof(lan_ifname));
    sysevent_get(sysevent_fd, sysevent_token, "current_wan_ipaddr", current_wan_ipaddr, sizeof(current_wan_ipaddr));

    memset(firewall_enabled, 0, sizeof(firewall_enabled));
    syscfg_get(NULL, "firewall_enabled", firewall_enabled, sizeof(firewall_enabled));
    isFirewallEnabled = (0 == strcmp("0", firewall_enabled)) ? 0 : 1;

    memset(bridge_mode, 0, sizeof(bridge_mode));
    sysevent_get(sysevent_fd, sysevent_token, "bridge_mode", bridge_mode, sizeof(bridge_mode));
    isBridgeMode = (0 == strcmp("0", bridge_mode)) ? 0 : 1;

    wan_service_status[0] = '\0';
    sysevent_get(sysevent_fd, sysevent_token, "wan_service-status", wan_service_status, sizeof(wan_service_status));
    isWanServiceReady = (0 == strcmp("started", wan_service_status)) ? 1 : 0;

    memset(nat_enabled, 0, sizeof(nat_enabled));
    syscfg_get(NULL, "nat_enabled", nat_enabled, sizeof(nat_enabled));
    isNatEnabled = atoi(nat_enabled);
    if (isNatEnabled == 1)
    {
        isNatReady = 1;
        safec_rc = strcpy_s(natip4, sizeof(natip4),current_wan_ipaddr);
        ERR_CHK(safec_rc);
    }

    syscfg_get(NULL, "firewall_level", firewall_level, sizeof(firewall_level));
    syscfg_get(NULL, "firewall_levelv6", firewall_levelv6, sizeof(firewall_levelv6));

    isWanReady = (0 == strcmp("0.0.0.0", current_wan_ipaddr)) ? 0 : 1;
    //FIREWALL_DEBUG("Exiting prepare_globals_from_configuration\n");
    return (0);
}


/*
 ********************************************************************
 *                                                                  *
 ********************************************************************
 */
static void printhelp(char *name)
{
    printf ("Usage %s event_name --port sysevent_port --ip sysevent_ip --help\n", name);
}

/*
 * Procedure     : get_options
 * Purpose       : read commandline parameters and set configurable
 *                 parameters
 * Parameters    :
 *    argc       : The number of input parameters
 *    argv       : The input parameter strings
 * Return Value  :
 *   the index of the first not optional argument
 */
static int get_options(int argc, char **argv)
{
    int c;

    while (1)
    {
        int option_index = 0;
        static struct option long_options[] =
        {
           {"port", 1, 0, 'p'},
           {"ip", 1, 0, 'i'},
           {"help", 0, 0, 'h'},
           {0, 0, 0, 0}
        };

        // optstring has a leading : to stop debug output
        // p takes an argument
        // i takes an argument
        // h takes no argument
        // w takes no argument
        c = getopt_long (argc, argv, ":p:i:h", long_options, &option_index);
        if (c == -1)
        {
           break;
        }

        switch (c)
        {
           case 'p':
              sysevent_port = (0x0000FFFF & (unsigned short) atoi(optarg));
              break;

           case 'i':
              snprintf(sysevent_ip, sizeof(sysevent_ip), "%s", optarg);
              break;

           case 'h':
           case '?':
              printhelp(argv[0]);
              return -1;

           default:
              printhelp(argv[0]);
              break;
        }
    }
    return(optind);
}

/*
 *  Procedure     : do_lan2wan_misc
 *  Purpose       : prepare the nft conf file that establishes all
 *                  ipv4 firewall rules pertaining to traffic
 *                  from the lan to the wan for misc cases
 *  Parameters    :
 *    fw_file     : The name of the file to which the firewall rules are written
 * Return Values  :
 *    0           : Success
 *   -1           : Bad input parameters
 *   -2           : Could not open firewall file
 */
static int do_lan2wan_misc(const char *fw_file)
{
    FIREWALL_DEBUG("Entering do_lan2wan_misc\n");

    char udp_ports[128] = {0};
    char tcp_ports[128] = {0};

    if (NULL == fw_file)
    {
        return (-1);
    }

    if (isWanReady && strncasecmp(firewall_level, "High", strlen("High")) == 0)
    {
        // enforce high security - per requirement
        snprintf(tcp_ports, sizeof(tcp_ports), "80, 8080, 443, 53, 119, 123, 25, 110, 143, \
                                                465, 587, 993, 995, 1723, 3689");
        snprintf(udp_ports, sizeof(udp_ports), "53, 119, 123, 500, 4500, 62515");
    }

    FILE *fp = fopen(fw_file, "a+");
    if (NULL == fp)
    {
        return (-2);
    }

    //lan2wan_misc chain
    fprintf(fp, "%schain lan2wan_misc {\n", INDENT_4);
    if(strlen(udp_ports))
        fprintf(fp, "%sip protocol udp udp dport { %s } counter return\n", INDENT_8, udp_ports);
    if(strlen(tcp_ports))
        fprintf(fp, "%sip protocol tcp tcp dport { %s } counter return\n", INDENT_8, tcp_ports);
    if(strlen(udp_ports) || strlen(tcp_ports))
    {
        fprintf(fp, "%sct state established,related return\n", INDENT_8);
        fprintf(fp, "%sjump xlog_drop_lan2wan_misc\n", INDENT_8);
    }
    fprintf(fp, "%s}\n", INDENT_4);

    //xlog_drop_lan2wan_misc chain
    fprintf(fp, "%schain xlog_drop_lan2wan_misc {\n", INDENT_4);
    fprintf(fp, "%scounter drop\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);

    //xlog_accept_lan2wan chain
    fprintf(fp, "%schain xlog_accept_lan2wan {\n", INDENT_4);
    fprintf(fp, "%scounter accept\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);

    fclose(fp);

    FIREWALL_DEBUG("Exiting do_lan2wan_misc\n");
    return(0);
}

/*
 *  Procedure     : do_lan2wan
 *  Purpose       : prepare the nft conf file that establishes all
 *                  ipv4 firewall rules pertaining to traffic
 *                  from the lan to the wan
 *  Parameters    :
 *    fw_file     : The name of the file to which the firewall rules are written
 * Return Values  :
 *    0           : Success
 *   -1           : Bad input parameters
 *   -2           : Could not open firewall file
 */
static int do_lan2wan(const char *fw_file)
{
    FIREWALL_DEBUG("Entering do_lan2wan\n");

    if (NULL == fw_file)
    {
        return (-1);
    }

    FILE *fp = fopen(fw_file, "a+");
    if (NULL == fp)
    {
        return (-2);
    }

    //forward chain
    fprintf(fp, "%schain forward {\n", INDENT_4);
    fprintf(fp, "%stype filter hook forward priority 0; policy accept;\n", INDENT_8);
    fprintf(fp, "%siifname \"%s\" oifname \"%s\" jump lan2wan\n", INDENT_8, "brlan0", "erouter0");
    fprintf(fp, "%s}\n", INDENT_4);

    //lan2wan chain
    fprintf(fp, "%schain lan2wan {\n", INDENT_4);
    fprintf(fp, "%sjump lan2wan_misc\n", INDENT_8);
    fprintf(fp, "%sct state new jump xlog_accept_lan2wan\n", INDENT_8);
    fprintf(fp, "%sct state established,related jump xlog_accept_lan2wan\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);

    fclose(fp);

    do_lan2wan_misc(fw_file);
    FIREWALL_DEBUG("Exiting do_lan2wan\n");
    return(0);
}

/*
 *  Procedure     : do_nonat
 *  Purpose       : prepare the nft conf file for forwarding incoming packets to a lan hosts
 *  Parameters    :
 *    fw_file     : The name of the file to which the firewall rules are written
 *  Return Values :
 *     0          : done
 */
static int do_nonat(const char *fw_file)
{
    char udp_ports[128] = {0};
    char tcp_ports[128] = {0};
    char icmp_type[32] = {0};

    if (NULL == fw_file)
    {
        return (-1);
    }

    if (isNatEnabled == 0 /*NAT_DISABLE*/)
    {
       return(0);
    }

    FIREWALL_DEBUG("Entering do_nonat\n");
    if (strncasecmp(firewall_level, "High", strlen("High")) != 0)
    {
        // if we are not doing nat, restrict wan to lan traffic per security settings
        if (strncasecmp(firewall_level, "Medium", strlen("Medium")) == 0)
        {
            snprintf(udp_ports, sizeof(udp_ports), "1124, 6346");
            snprintf(tcp_ports, sizeof(tcp_ports), "113, 1214, 6881-6999, 6346, 49152-65534");
            snprintf(icmp_type, sizeof(icmp_type), "echo-request");
        }
        else if (strncasecmp(firewall_level, "Low", strlen("Low")) == 0)
        {
            snprintf(tcp_ports, sizeof(tcp_ports), "113");
        }
        else
        {
        }
    }

    FILE *fp = fopen(fw_file, "a+");
    if (NULL == fp)
    {
        return (-2);
    }

    //wan2lan_nonat chain
    fprintf(fp, "%schain wan2lan_nonat {\n", INDENT_4);
    if(strlen(udp_ports))
        fprintf(fp, "%sip protocol udp udp dport { %s } counter return\n", INDENT_8, udp_ports);
    if(strlen(tcp_ports))
        fprintf(fp, "%sip protocol tcp tcp dport { %s } counter return\n", INDENT_8, tcp_ports);
    if(strlen(icmp_type))
        fprintf(fp, "%sicmp type %s return\n", INDENT_8, icmp_type);
    fprintf(fp, "%sip daddr %s/%s jump xlog_accept_wan2lan\n", INDENT_8, lan_ipaddr, lan_netmask);
    fprintf(fp, "%s}\n", INDENT_4);

    //xlog_accept_wan2lan chain
    fprintf(fp, "%schain xlog_accept_wan2lan {\n", INDENT_4);
    fprintf(fp, "%scounter accept\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);

    fclose(fp);

    FIREWALL_DEBUG("Exiting do_nonat\n");
    return (0);
}

/*
 *  Procedure     : add_usgv2_wan2lan_general_rules
 *  Purpose       : prepare the nft conf file for wan to lan general rules
 *  Parameters    :
 *    fw_file     : The name of the file to which the firewall rules are written
 *  Return Values :
 *     0          : done
 */
static int add_usgv2_wan2lan_general_rules(const char *fw_file)
{
    FIREWALL_DEBUG("Entering add_usgv2_wan2lan_general_rules\n");

    char udp_ports[128] = {0};
    char tcp_ports[128] = {0};
    char icmp_type[32] = {0};

    if (NULL == fw_file)
    {
        return (-1);
    }

    if (strncasecmp(firewall_level, "High", strlen("High")) == 0)
    {
        //fprintf(fp, "-A wan2lan_misc -j xlog_drop_wan2lan\n");
    }
    else if (strncasecmp(firewall_level, "Medium", strlen("Medium")) == 0)
    {
        snprintf(tcp_ports, sizeof(tcp_ports), "113, 1214, 6881-6999, 6346, 49152-65534");
        snprintf(udp_ports, sizeof(udp_ports), "1214, 6346");
        snprintf(icmp_type, sizeof(icmp_type), "echo-request");
    }
    else if (strncasecmp(firewall_level, "Low", strlen("Low")) == 0)
    {
        snprintf(tcp_ports, sizeof(tcp_ports), "113");
    }
    else if (strncasecmp(firewall_level, "Custom", strlen("Custom")) == 0)
    {
    }

    FILE *fp = fopen(fw_file, "a+");
    if (NULL == fp)
    {
        return (-2);
    }

    //wan2lan_misc chain
    fprintf(fp, "%schain wan2lan_misc {\n", INDENT_4);
    if(strlen(tcp_ports))
        fprintf(fp, "%sip protocol tcp tcp dport { %s } jump xlog_drop_wan2lan\n", INDENT_8, tcp_ports);
    if(strlen(udp_ports))
        fprintf(fp, "%sip protocol udp udp dport { %s } jump xlog_drop_wan2lan\n", INDENT_8, udp_ports);
    if(strlen(icmp_type))
        fprintf(fp, "%sicmp type %s jump xlog_drop_wan2lan\n", INDENT_8, icmp_type);
    fprintf(fp, "%sjump xlog_drop_wan2lan\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);

    //xlog_drop_wan2lan chain
    fprintf(fp, "%schain xlog_drop_wan2lan {\n", INDENT_4);
    fprintf(fp, "%scounter drop\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);

    fclose(fp);

    FIREWALL_DEBUG("Exiting add_usgv2_wan2lan_general_rules\n");
    return (0);
}

/*
 *  Procedure     : do_wan2lan_misc
 *  Purpose       : prepare the nft conf file for forwarding incoming packets to a lan host
 *  Parameters    :
 *    fw_file     : The name of the file to which the firewall rules are written
 *  Return Values :
 *     0               : done
 */
static int do_wan2lan_misc(const char *fw_file)
{
    FIREWALL_DEBUG("Entering do_wan2lan_misc\n");
    add_usgv2_wan2lan_general_rules(fw_file);
    FIREWALL_DEBUG("Exiting do_wan2lan_misc\n");
    return(0);
}


/*
 *  Procedure     : do_wan2lan
 *  Purpose       : prepare the nft conf file that establishes all
 *                  ipv4 firewall rules pertaining to traffic
 *                  from the wan to the lan
 *  Parameters    :
 *    fw_file     : The name of the file to which the firewall rules are written
 * Return Values  :
 *    0           : Success
 *   -1           : Bad input parameters
 *   -2           : Could not open firewall file
 */
static int do_wan2lan(const char *fw_file)
{
    FIREWALL_DEBUG("Entering do_wan2lan\n");

    if (NULL == fw_file)
    {
        return (-1);
    }

    FILE *fp = fopen(fw_file, "a+");
    if (NULL == fp)
    {
        return (-2);
    }

    //forward chain
    fprintf(fp, "%schain forward {\n", INDENT_4);
    fprintf(fp, "%stype filter hook forward priority 0; policy accept;\n", INDENT_8);
    fprintf(fp, "%siifname \"%s\" oifname \"%s\" jump wan2lan\n", INDENT_8, "erouter0", "brlan0");
    fprintf(fp, "%s}\n", INDENT_4);

    //wan2lan chain
    fprintf(fp, "%schain wan2lan {\n", INDENT_4);
    fprintf(fp, "%sct state established,related accept\n", INDENT_8);
    fprintf(fp, "%sjump wan2lan_nonat\n", INDENT_8);
    fprintf(fp, "%sjump wan2lan_misc\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);

    fclose(fp);

    do_nonat(fw_file);
    do_wan2lan_misc(fw_file);

    FIREWALL_DEBUG("Exiting do_wan2lan\n");
    return(0);
}

/*
 *  Procedure     : do_wan2self_ports
 *  Purpose       : prepare the nft conf file to allow or deny access to some ports
 *  Parameters    :
 *    fw_file     : The name of the file to which the firewall rules are written
 *  Return Values :
 *     0          : done
 */
static int do_wan2self_ports(const char *fw_file)
{
    char tcp_ports[128] = {0};
    char icmp_type[128] = {0};
    char jump_chain[32] = {0};

    if (NULL == fw_file)
    {
        return (-1);
    }

    if (strncasecmp(firewall_level, "High", strlen("High")) != 0)
    {
        if (strncasecmp(firewall_level, "Medium", strlen("Medium")) == 0)
        {
            snprintf(tcp_ports, sizeof(tcp_ports), "113");
            snprintf(icmp_type, sizeof(icmp_type), "echo-request");
        }
        else if (strncasecmp(firewall_level, "Low", strlen("Low")) == 0)
        {
             snprintf(tcp_ports, sizeof(tcp_ports), "113");
             #if defined(CONFIG_CCSP_DROP_ICMP_PING)
             snprintf(icmp_type, sizeof(icmp_type), "echo-request");
             #else
             snprintf(icmp_type, sizeof(icmp_type), "echo-request limit rate 3/second");
             #endif
        }
        else if (strncasecmp(firewall_level, "Custom", strlen("Custom")) == 0)
        {
        }
        else //None
        {
            snprintf(icmp_type, sizeof(icmp_type), "echo-request limit rate 3/second");
        }

        snprintf(jump_chain, sizeof(jump_chain), "xlog_accept_wan2self");
    }
    else //High Level
    {
        snprintf(tcp_ports, sizeof(tcp_ports), "113");
        snprintf(icmp_type, sizeof(icmp_type), "echo-request");
        snprintf(jump_chain, sizeof(jump_chain), "xlog_drop_wan2self");
    }

    FILE *fp = fopen(fw_file, "a+");
    if (NULL == fp)
    {
        return (-2);
    }

    fprintf(fp, "%schain wan2self_ports {\n", INDENT_4);
    if(strlen(tcp_ports))
        fprintf(fp, "%sip protocol tcp tcp dport { %s } jump %s\n", INDENT_8, tcp_ports, jump_chain);
    if(strlen(icmp_type))
        fprintf(fp, "%sicmp type %s jump %s\n", INDENT_8, icmp_type, jump_chain);
    fprintf(fp, "%s}\n", INDENT_4);

    fprintf(fp, "%schain xlog_drop_wan2self {\n", INDENT_4);
    fprintf(fp, "%scounter drop\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);

    fprintf(fp, "%schain xlog_accept_wan2self {\n", INDENT_4);
    fprintf(fp, "%scounter accept\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);

    fclose(fp);

    FIREWALL_DEBUG("Exiting do_wan2self_ports\n");
    return(0);
}

/*
 *  Procedure     : do_wan2self
 *  Purpose       : prepare the nft conf file file that establishes all
 *                  ipv4 firewall rules pertaining to traffic
 *                  from the wan to utopia
 *  Parameters    :
 *    fw_file     : The name of the file to which the firewall rules are written
 * Return Values  :
 *    0           : Success
 *   -1           : Bad input parameters
 *   -2           : Could not open firewall file
 */
static int do_wan2self(const char *fw_file)
{
    FIREWALL_DEBUG("Entering do_wan2self\n");

    if (NULL == fw_file)
    {
        return (-1);
    }

    FILE *fp = fopen(fw_file, "a+");
    if (NULL == fp)
    {
        return (-2);
    }

    //input chain
    fprintf(fp, "%schain input {\n", INDENT_4);
    fprintf(fp, "%stype filter hook input priority 0; policy accept;\n", INDENT_8); // This priority to be re-visited
    fprintf(fp, "%siifname \"%s\" jump wan2self\n", INDENT_8, "erouter0"); // This hard-coding to be removed
    fprintf(fp, "%s}\n", INDENT_4);

    //wan2self chain
    fprintf(fp, "%schain wan2self {\n", INDENT_4);
    fprintf(fp, "%sjump wan2self_ports\n", INDENT_8);
    fprintf(fp, "%sct state established,related accept\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);
    fclose(fp);

    do_wan2self_ports(fw_file);

    FIREWALL_DEBUG("Exiting do_wan2self\n");
    return(0);
}

/*
 *  Procedure     : prepare_filter_firewall
 *  Purpose       : prepare the nft conf file for add ipv4 filter table
 *  Parameters    :
 *    fw_file     : The name of the file to which the firewall rules are written
 * Return Values  :
 *    0           : Success
 *   -1           : Bad input parameters
 *   -2           : Could not open firewall file
 */
int prepare_filter_firewall(const char *fw_file)
{
    if (NULL == fw_file)
    {
        return (-1);
    }

    FILE *fp = fopen(fw_file, "a+");
    if (NULL == fp)
    {
        return (-2);
    }

    fprintf(fp, "table ip filter {\n");
    fclose(fp);

    //BEGIN: custom chains under ip filter
    do_lan2wan(fw_file);
    do_wan2lan(fw_file);
    do_wan2self(fw_file);
    //END: custom chains under ip filter

    fp = fopen(fw_file, "a+");
    if (NULL == fp)
    {
        return (-2);
    }
    fprintf(fp, "}\n");
    fclose(fp);

    return(0);
}

/*
 *  Procedure     : prepare_nat_firewall
 *  Purpose       : prepare the firewall rules needed for NAT.
 *  Parameters    :
 *    fw_file     : The name of the file to which the firewall rules are written
 * Return Values  :
 *    0           : Success
 *   -1           : Bad input parameters
 *   -2           : Could not open firewall file
 * Notes          :
 */
int prepare_nat_firewall(const char *fw_file)
{
    /*
     * fw_file is the name of the file that we write firewall statement to.
     * This file is used by iptables-restore to provision the firewall.
     */
    if (NULL == fw_file)
    {
        return (-1);
    }

    FILE *fp = fopen(fw_file, "a+");
    if (NULL == fp)
    {
        return (-2);
    }

     //Create the nft table with POSTROUTING and PREROUTING chains
    fprintf(fp, "table ip v4nat {\n");
    fprintf(fp, "%schain POSTROUTING {\n", INDENT_4);
    fprintf(fp, "%stype nat hook postrouting priority 100; policy accept;\n", INDENT_8); // This priority to be re-visited
    fprintf(fp, "%soifname \"%s\" masquerade\n", INDENT_8, "erouter0"); // This hard-coding to be removed
    fprintf(fp, "%s}\n", INDENT_4);
    fprintf(fp, "%schain PREROUTING {\n", INDENT_4);
    fprintf(fp, "%stype nat hook prerouting priority -100; policy accept;\n", INDENT_8); // This priority to be re-visited
    fprintf(fp, "%s}\n", INDENT_4);
    fprintf(fp, "}\n");

    fclose(fp);
    return 0;
}

/*
 * Name           :  service_init
 * Purpose        :  Initialize resources & retrieve configurations
 *                   required for firewall service
 * Parameters     :
 *    argc        :  Count of arguments (excludes event-name)
 *    argv        :  Array of arguments
 * Return Values  :
 *    0           : Success
 *    < 0         : Error code
 */
static int service_init (int argc, char **argv)
{
    int rc = 0;
    char* pCfg = CCSP_MSG_BUS_CFG;
    int ret = 0;

    snprintf(sysevent_ip, sizeof(sysevent_ip), "127.0.0.1");
    sysevent_port = SE_SERVER_WELL_KNOWN_PORT;

    get_options(argc, argv);

    sysevent_fd =  sysevent_open(sysevent_ip, sysevent_port, SE_VERSION, sysevent_name, &sysevent_token);
    if (0 > sysevent_fd)
    {
       printf("Unable to register with sysevent daemon at %s %u.\n", sysevent_ip, sysevent_port);
       rc = -2;
       goto ret_err;
    }

#ifdef DBUS_INIT_SYNC_MODE
    ret = CCSP_Message_Bus_Init_Synced(firewall_component_id, pCfg, &bus_handle, Ansc_AllocateMemory_Callback, Ansc_FreeMemory_Callback);
#else
    ret = CCSP_Message_Bus_Init((char *)firewall_component_id, pCfg, &bus_handle, (CCSP_MESSAGE_BUS_MALLOC)Ansc_AllocateMemory_Callback, Ansc_FreeMemory_Callback);
#endif
    if ( ret == -1 )
    {
        // Dbus connection error
        // Comment below
        fprintf(stderr, "%d, DBUS connection error\n", CCSP_MESSAGE_BUS_CANNOT_CONNECT);
        fprintf(stderr, "%d", CCSP_MESSAGE_BUS_CANNOT_CONNECT);
        bus_handle = NULL;
    }

    time_t now;
    time(&now);
    if (NULL == localtime_r((&now), (&local_now)))
    {
        rc = -3;
        goto ret_err;
    }

    prepare_globals_from_configuration();

    // firewall_lib_init(bus_handle, sysevent_fd, sysevent_token);

ret_err:
    return rc;
}

/*
 *  Procedure     : prepare_ipv4_firewall
 *  Purpose       : prepare the firewall rules needed for filter
 *  Parameters    :
 *    fw_file     : The name of the file to which the firewall rules are written
 * Return Values  :
 *    0           : Success
 *   -1           : Bad input parameters
 *   -2           : Could not open firewall file
 */
int prepare_ipv4_firewall(const char *fw_file)
{
    if (isFirewallEnabled && !isBridgeMode)
    {
        fprintf(stderr, "-- prepare_enabled_ipv4_firewall isWanServiceReady=%d\n", isWanServiceReady);
        prepare_enabled_ipv4_firewall(fw_file);
    }
    else
    {
        // TO DO
        //prepare_disabled_ipv4_firewall(raw_fp, mangle_fp, nat_fp, filter_fp);
    }
    return (0);
}

/*
 *  Procedure     : prepare_enabled_ipv4_firewall
 *  Purpose       : prepare ipv4 firewall
 *  Parameters    :
 *   fw_file      : The name of the file to which the firewall rules are written
 */
static int prepare_enabled_ipv4_firewall(const char *fw_file)
{
    /*
     * fw_file is the name of the file that we write firewall statement to.
     * This file is used by iptables-restore to provision the firewall.
     */
    if (NULL == fw_file)
    {
        return (-1);
    }

    FILE *fp = fopen(fw_file, "a+");
    if (NULL == fp)
    {
        return (-2);
    }

    //Create the filter table
    fprintf(fp,"add table ip v4filter\n");

    //Create the FORWARD chain in the filter table
    fprintf(fp, "add chain ip v4filter FORWARD { type filter hook forward priority 0 ; }\n");

    //Create the lan2wan, wan2lan chains
    fprintf(fp, "add chain ip v4filter lan2wan { type filter hook forward priority 100 ; }\n");
    fprintf(fp, "add rule ip v4filter lan2wan iifname brlan0 oifname erouter0 accept\n");
    fprintf(fp, "add chain ip v4filter wan2lan { type filter hook forward priority 200 ; }\n");
    fprintf(fp, "add rule ip v4filter wan2lan iifname erouter0 oifname brlan0 accept\n");

    fclose(fp);

    //Add Port forwarding rules
    do_port_forwarding(fw_file);

    //Add Port triggering
    //do_lan2wan(fp);

    return (0);
}

/*
 *  Procedure     : do_port_forwarding
 *  Purpose       : prepare the nftables statements for forwarding incoming packets to a lan host
 *  Parameters    :
 *   fw_file      : The name of the file to which the firewall rules are written
 *  Return Values :
 *     0          : done
 */
static int do_port_forwarding(const char *fw_file)
{

   /*
    * For each type of port forwarding (single_port, port_range etc) there are two distinct iptables rules:
    *   a PREROUTING DNAT rule
    *   an ACCEPT rule
    */

    if(isBridgeMode)
    {
        printf("do_port_forwarding : Device is in bridge mode returning\n");
        return(0);
    }

    do_single_port_forwarding(fw_file);
    do_port_range_forwarding(fw_file);

    return(0);
}

/*
 *  Procedure     : do_lanattack
 *  Purpose       : prepare the firewall rules needed to prevent lan attack.
 *  Parameters    :
 *    fw_file     : The name of the file to which the firewall rules are written
 * Return Values  :
 *    0           : Success
 *   -1           : Bad input parameters
 *   -2           : Could not open firewall file
 * Notes          :
 */
int do_lanattack(const char *fw_file)
{
    /*
     * fw_file is the name of the file that we write firewall statement to.
     * This file is used by nft-restore to provision the firewall.
     */
    if (NULL == fw_file)
    {
        return (-1);
    }

    FILE *fp = fopen(fw_file, "a+");
    if (NULL == fp)
    {
        return (-2);
    }
    fprintf(fp, "table inet filter {\n");
    fprintf(fp, "%schain input {\n", INDENT_4);
    fprintf(fp, "%stype filter hook input priority filter; policy accept;\n", INDENT_8); // This priority to be re-visited
    fprintf(fp, "%siifname \"%s\" jump lan2self\n", INDENT_8, "brlan0"); // This hard-coding to be removed
    fprintf(fp, "%s}\n", INDENT_4);
    fprintf(fp, "%schain lan2self {\n", INDENT_4);
    fprintf(fp, "%sjump lanattack\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);
    fprintf(fp, "%schain lanattack {\n", INDENT_4);
    fprintf(fp, "%sip saddr 10.0.0.1 ip daddr 10.0.0.1 jump xlog_drop_lanattack\n", INDENT_8);
    fprintf(fp, "%sip saddr 127.0.0.1 jump xlog_drop_lanattack\n", INDENT_8);
    fprintf(fp, "%sip daddr 127.0.0.1 jump xlog_drop_lanattack\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);
    fprintf(fp, "%schain xlog_drop_lanattack {\n", INDENT_4);
    fprintf(fp, "%slog prefix \"UTOPIA: FW.LANATTACK DROP \" limit rate 1/minute\n", INDENT_8);
    fprintf(fp, "%sdrop\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);
    fprintf(fp, "}\n");
    fclose(fp);
    return (0);
}

/*
 *  Procedure     : do_wanattack
 *  Purpose       : prepare the firewall rules needed to prevent wan attack.
 *  Parameters    :
 *    fw_file     : The name of the file to which the firewall rules are written
 * Return Values  :
 *    0           : Success
 *   -1           : Bad input parameters
 *   -2           : Could not open firewall file
 * Notes          :
 */
int do_wanattack(const char *fw_file)
{
    /*
     * fw_file is the name of the file that we write firewall statement to.
     * This file is used by nft-restore to provision the firewall.
     */
    if (NULL == fw_file)
    {
        return (-1);
    }

    FILE *fp = fopen(fw_file, "a+");
    if (NULL == fp)
    {
        return (-2);
    }
    fprintf(fp, "table inet filter {\n");
    fprintf(fp, "%schain input {\n", INDENT_4);
    fprintf(fp, "%stype filter hook input priority filter; policy accept;\n", INDENT_8); // This priority to be re-visited
    fprintf(fp, "%siifname \"%s\" jump wan2self\n", INDENT_8, "erouter0"); // This hard-coding to be removed
    fprintf(fp, "%s}\n", INDENT_4);
    fprintf(fp, "%schain wan2self {\n", INDENT_4);
    fprintf(fp, "%sjump wanattack\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);
    fprintf(fp, "%schain wanattack {\n", INDENT_4);
    //fprintf(fp, "%saccept\n", INDENT_8);

    fprintf(fp, "%sicmp type address-mask-request limit rate 6/hour burst 1 packets log prefix \"DoS Attack - Smurf Attack\" level warn\n", INDENT_8);
    fprintf(fp, "%sicmp type address-mask-request jump xlog_drop_wanattack\n", INDENT_8);
    fprintf(fp, "%sicmp type timestamp-request limit rate 6/hour burst 1 packets log prefix \"DoS Attack - Smurf Attack\" level warn\n", INDENT_8);
    fprintf(fp, "%sicmp type timestamp-request jump xlog_drop_wanattack\n", INDENT_8);
    fprintf(fp, "%sip protocol icmp limit rate 5/second burst 10 packets return\n", INDENT_8);
    fprintf(fp, "%sip protocol icmp limit rate 6/hour burst 1 packets log prefix \"DoS Attack - ICMP Flooding\" level warn\n", INDENT_8);
    fprintf(fp, "%sip protocol icmp jump xlog_drop_wanattack\n", INDENT_8);
    fprintf(fp, "%stcp flags syn limit rate 10/second burst 20 packets return\n", INDENT_8);
    fprintf(fp, "%stcp flags syn limit rate 6/hour burst 1 packets log prefix \"DoS Attack - TCP SYN Flooding\" level warn\n", INDENT_8);
    fprintf(fp, "%stcp flags syn jump xlog_drop_wanattack\n", INDENT_8);
    fprintf(fp, "%sip protocol udp ip saddr %s ip daddr 224.0.0.0/8 return\n", INDENT_8, current_wan_ipaddr);
    fprintf(fp, "%sip saddr %s limit rate 6/hour burst 1 packets log prefix \"DoS Attack - LAND Attack\" level warn\n", INDENT_8, current_wan_ipaddr);
    fprintf(fp, "%sip saddr %s jump xlog_drop_wanattack\n", INDENT_8, current_wan_ipaddr);
    fprintf(fp, "%stcp flags rst limit rate 2/second burst 2 packets accept\n", INDENT_8);
    fprintf(fp, "%sip saddr %s jump xlog_drop_wanattack\n", INDENT_8, lan_ipaddr);
    fprintf(fp, "%sip daddr %s jump xlog_drop_wanattack\n", INDENT_8, lan_ipaddr);
    fprintf(fp, "%sip saddr 127.0.0.1 jump xlog_drop_wanattack\n", INDENT_8);
    fprintf(fp, "%sip daddr 127.0.0.1 jump xlog_drop_wanattack\n", INDENT_8);

    fprintf(fp, "%s}\n", INDENT_4);
    fprintf(fp, "%schain xlog_drop_wanattack {\n", INDENT_4);
    fprintf(fp, "%sdrop\n", INDENT_8);
    fprintf(fp, "%s}\n", INDENT_4);
    fprintf(fp, "}\n");
    fclose(fp);
    return (0);
}

/*
 =================================================================
              Port Forwarding
 =================================================================
*/
/*
 *  Procedure     : do_single_port_forwarding
 *  Purpose       : prepare the nftable statements for single port forwarding
 *  Parameters    :
 *   fw_file      : The name of the file to which the firewall rules are written
 *  Return Values :
 *     0          : done
 *    -1          : bad input parameter
 *    -2          : Could not open firewall file
 */
static int do_single_port_forwarding(const char *fw_file)
{
    /*
     * syscfg tuple SinglePortForward_x, where x is a digit
     * keeps track of the syscfg namespace of a defined port forwarding rule.
     * We iterate through these tuples until we dont find another instance in syscfg.
     */
    int idx, rc, count = 0;
    char namespace[MAX_NAMESPACE], query[MAX_QUERY] = {0};
    char toip[MAX_IP4_SIZE];
    char toipv6[MAX_IP6_SIZE];
    char external_port[10];
    char internal_port[10];

    if (NULL == fw_file)
    {
        return (-1);
    }

    FILE *filter_fp = fopen(fw_file, "a+");
    if (NULL == filter_fp)
    {
        return (-2);
    }

    query[0] = '\0';
    //FIREWALL_DEBUG("Entering do_single_port_forwarding\n");
    rc = syscfg_get(NULL, "SinglePortForwardCount", query, sizeof(query));
    if (0 != rc || '\0' == query[0])
    {
        goto SinglePortForwardNext;
    }
    else
    {
        count = atoi(query);
        if (0 == count)
        {
           goto SinglePortForwardNext;
        }
        if (MAX_SYSCFG_ENTRIES < count)
        {
           count = MAX_SYSCFG_ENTRIES;
        }
    }

    for (idx=1 ; idx<=count ; idx++)
    {
        namespace[0] = '\0';
        snprintf(query, sizeof(query), "SinglePortForward_%d", idx);
        rc = syscfg_get(NULL, query, namespace, sizeof(namespace));
        if (0 != rc || '\0' == namespace[0])
        {
           continue;
        }
        //FIREWALL_DEBUG("PortMapping:Index %d\n" COMMA idx);

        // Get enabled status
        query[0] = '\0';
        rc = syscfg_get(namespace, "enabled", query, sizeof(query));
        if (0 != rc || '\0' == query[0])
        {
           continue;
        }
        else if ((0 == strcmp("0", query)) || (0 == strcasecmp("false", query)))
        {
          continue;
        }
        //FIREWALL_DEBUG("PortMapping:Enable %s\n" COMMA query);

        // Get the ip address to forward to
        toip[0] = '\0';
        toipv6[0] = '\0';
        rc = syscfg_get(namespace, "to_ip", toip, sizeof(toip));
        /* some time user only need IPv6 forwarding, in this case 255.255.255.255 will be set as toip.
         * so we needn't do anything about those entry */
        if (0 != rc || '\0' == toip[0] || strcmp("255.255.255.255", toip) == 0 )
        {
           continue;
        }
        //FIREWALL_DEBUG("PortMapping:Internal Client IPv4 %s\n" COMMA toip);

        rc = syscfg_get(namespace, "to_ipv6", toipv6, sizeof(toipv6));

        //FIREWALL_DEBUG("PortMapping:Internal Client IPv6 %s\n" COMMA toipv6);

        // Get the destination port for the protocol we are forwarding
        external_port[0] = '\0';
        rc = syscfg_get(namespace, "external_port", external_port, sizeof(external_port));
        if (0 != rc || '\0' == external_port[0])
        {
           continue;
        }
        //FIREWALL_DEBUG("PortMapping:External Port %s\n" COMMA external_port);

        // Get the forwarded destination port for the protocol
        internal_port[0] = '\0';
        rc = syscfg_get(namespace, "internal_port", internal_port, sizeof(internal_port));
        if (0 != rc || '\0' == internal_port[0])
        {
            snprintf(internal_port, sizeof(internal_port), "%s", external_port);
        }
        //FIREWALL_DEBUG("PortMapping:Internal Port %s\n" COMMA internal_port);

        char port_modifier[12];
        if ('\0' == internal_port[0] || 0 == strcmp(internal_port, external_port) || 0 == strcmp(internal_port, "0") )
        {
            port_modifier[0] = '\0';
        }
        else
        {
            snprintf(port_modifier, sizeof(port_modifier), ":%s", internal_port);
        }

        // Get forwarded protocol
        char prot[10];
        prot[0] = '\0';
        rc = syscfg_get(namespace, "protocol", prot, sizeof(prot));
        if (0 != rc || '\0' == prot[0])
        {
            snprintf(prot, sizeof(prot), "%s", "both");
        }
        //FIREWALL_DEBUG("PortMapping:Protocol %s\n" COMMA prot);

        char *tmp = NULL;
        if(strcmp(internal_port, "0"))
        {
            tmp = internal_port;
        }
        else
        {
            tmp = external_port;
        }

        // Add nftable rules for Both/TCP traffic
        if ((0 == strcmp("both", prot) || 0 == strcmp("tcp", prot)))
        {
            if (isNatReady)
            {
                // old rules using iptables
                //fprintf(nat_fp, "-A prerouting_fromwan -p tcp -m tcp -d %s --dport %s -j DNAT --to-destination %s%s\n", natip4, external_port, toip, port_modifier);
                //fprintf(nat_fp, "-A prerouting_fromlan -p tcp -m tcp -d %s --dport %s -j DNAT --to-destination %s%s\n", natip4, external_port, toip, port_modifier);
                //fprintf(nat_fp, "-A postrouting_tolan -s %s.0/%s -p tcp -m tcp -d %s --dport %s -j SNAT --to-source %s\n", lan_3_octets, lan_netmask, toip, tmp, natip4);
                //fprintf(filter_fp, "-A wan2lan_forwarding_accept -p tcp -m tcp -d %s --dport %s -j xlog_accept_wan2lan\n", toip, external_port);
                //fprintf(filter_fp, "-A lan2wan_forwarding_accept -p tcp -m tcp -s %s --sport %s -j xlog_accept_lan2wan\n", toip, external_port);

                // new rules using nftables
                //fprintf(filter_fp, "add rule ip v4filter PREROUTING ip daddr %s tcp dport %s dnat to %s%s\n", natip4, external_port, toip, port_modifier);
                fprintf(filter_fp, "add rule ip v4nat PREROUTING ip daddr %s tcp dport %s dnat to %s%s\n", natip4, external_port, toip, port_modifier);
                fprintf(filter_fp, "add rule ip v4nat POSTROUTING ip saddr %s.0/%s ip daddr %s tcp dport %s snat to %s\n", lan_3_octets, lan_netmask, toip, tmp, natip4);
                fprintf(filter_fp, "add rule ip v4filter wan2lan ip daddr %s tcp dport %s counter log prefix \"WAN to LAN TCP: \" accept\n", toip, external_port);
                fprintf(filter_fp, "add rule ip v4filter lan2wan ip saddr %s tcp sport %s counter log prefix \"LAN to WAN TCP: \" accept\n", toip, external_port);
            }
        }

        // Add nftable rules for Both/TCP traffic
        if ((0 == strcmp("both", prot) || 0 == strcmp("udp", prot)))
        {
            if (isNatReady)
            {
                // old rules using iptables
                //fprintf(nat_fp, "-A prerouting_fromwan -p udp -m udp -d %s --dport %s -j DNAT --to-destination %s%s\n", natip4, external_port, toip, port_modifier);
                //fprintf(nat_fp, "-A prerouting_fromlan -p udp -m udp -d %s --dport %s -j DNAT --to-destination %s%s\n", natip4, external_port, toip, port_modifier);
                //fprintf(nat_fp, "-A postrouting_tolan -s %s.0/%s -p udp -m udp -d %s --dport %s -j SNAT --to-source %s\n", lan_3_octets, lan_netmask, toip, tmp, natip4);
                //fprintf(filter_fp, "-A wan2lan_forwarding_accept -p udp -m udp -d %s --dport %s -j xlog_accept_wan2lan\n", toip, external_port);
                //fprintf(filter_fp, "-A lan2wan_forwarding_accept -p udp -m udp -s %s --sport %s -j xlog_accept_lan2wan\n", toip, external_port);

                // new rules using nftables
                //fprintf(filter_fp, "add rule ip v4filter PREROUTING ip daddr %s udp dport %s dnat to %s%s\n", natip4, external_port, toip, port_modifier);
                fprintf(filter_fp, "add rule ip v4nat PREROUTING ip daddr %s udp dport %s dnat to %s%s\n", natip4, external_port, toip, port_modifier);
                fprintf(filter_fp, "add rule ip v4nat POSTROUTING ip saddr %s.0/%s ip daddr %s udp dport %s snat to %s\n", lan_3_octets, lan_netmask, toip, tmp, natip4);
                fprintf(filter_fp, "add rule ip v4filter wan2lan ip daddr %s udp dport %s counter log prefix \"WAN to LAN TCP: \" accept\n", toip, external_port);
                fprintf(filter_fp, "add rule ip v4filter lan2wan ip saddr %s udp sport %s counter log prefix \"LAN to WAN TCP: \" accept\n", toip, external_port);
            }
        }
    }

SinglePortForwardNext:
    //FIREWALL_DEBUG("Exiting do_single_port_forwarding\n");
    fclose(filter_fp);
    return(0);
}


/*
 *  Procedure     : do_port_range_forwarding
 *  Purpose       : prepare the nftables statements for port range forwarding
 *  Parameters    :
 *   fw_file      : The name of the file to which the firewall rules are written
 *  Return Values :
 *     0          : done
 *    -1          : bad input parameter
 *    -2          : Could not open firewall file
 */
static int do_port_range_forwarding(const char *fw_file)
{
    int idx, rc, count = 0;
    char namespace[MAX_NAMESPACE], query[MAX_QUERY] = {0};
    char toip[MAX_IP4_SIZE];
    char toipv6[MAX_IP6_SIZE];
    char public_ip[MAX_IP4_SIZE];
    char sdport[10];
    char edport[10];
    char portrange[30];
    char target_internal_port[40];
    char match_internal_port[40];

    if (NULL == fw_file)
    {
        return (-1);
    }

    FILE *filter_fp = fopen(fw_file, "a+");
    if (NULL == filter_fp)
    {
        return (-2);
    }

    query[0] = '\0';
    //FIREWALL_DEBUG("Entering do_port_range_forwarding\n");
    rc = syscfg_get(NULL, "PortRangeForwardCount", query, sizeof(query));
    if (0 != rc || '\0' == query[0])
    {
        goto PortRangeForwardNext;
    }
    else
    {
        count = atoi(query);
        if (0 == count)
        {
            goto PortRangeForwardNext;
        }
        if (MAX_SYSCFG_ENTRIES < count)
        {
            count = MAX_SYSCFG_ENTRIES;
        }
    }

    for (idx=1 ; idx<=count ; idx++)
    {
        namespace[0] = '\0';
        snprintf(query, sizeof(query), "PortRangeForward_%d", idx);
        rc = syscfg_get(NULL, query, namespace, sizeof(namespace));
        if (0 != rc || '\0' == namespace[0])
        {
            continue;
        }

        // Get enabled status
        query[0] = '\0';
        rc = syscfg_get(namespace, "enabled", query, sizeof(query));
        if (0 != rc || '\0' == query[0])
        {
            continue;
        }
        else if ((0 == strcmp("0", query)) || (0 == strcasecmp("false", query)))
        {
            continue;
        }

        // Get the ip address to forward to
        toip[0] = '\0';
        toipv6[0] = '\0';
        public_ip[0] = '\0';
        rc = syscfg_get(namespace, "to_ip", toip, sizeof(toip));
        /* some time user only need IPv6 forwarding, in this case 255.255.255.255 will be set as toip.
         * so we needn't do anything about those entry */
        if (0 != rc || '\0' == toip[0] || strcmp("255.255.255.255", toip) == 0 )
        {
            continue;
        }
        //FIREWALL_DEBUG("PortMapping:Internal Client IPv4 %s\n" COMMA toip);

        rc = syscfg_get(namespace, "public_ip", public_ip, sizeof(public_ip));
        /* In older version public ip field is not exist.
         * so if it get failed, keep doing the next step */
        if (0 == rc && '\0' != public_ip[0] )
        {
            // do one-2-one nat
            if ((0 != strcmp("0.0.0.0", public_ip)))
            {
                continue;
            }
        }

        rc = syscfg_get(namespace, "to_ipv6", toipv6, sizeof(toipv6));

        //FIREWALL_DEBUG("PortMapping:Internal Client IPv6 %s\n" COMMA toipv6);

        // Get the destination port for the protocol we are forwarding
        portrange[0]='\0';
        sdport[0] = '\0';
        edport[0] = '\0';
        rc = syscfg_get(namespace, "external_port_range", portrange, sizeof(portrange));
        if (0 != rc || '\0' == portrange[0])
        {
            continue;
        }
        else
        {
            if (2 != sscanf(portrange, "%10s %10s", sdport, edport))
            {
                continue;
            }
        }
        //FIREWALL_DEBUG("PortMapping:External Port Start Range %s\n" COMMA sdport);
        //FIREWALL_DEBUG("PortMapping:External Port End Range %s\n" COMMA edport);

        // Get the port range
        int s = atoi(sdport);
        int e = atoi(edport);
        int range= e-s;
        if (0 > range)
        {
            range=0;
        }

        // Get forwarded destination port for the protocol
        char toport[10];
        int internal_port = 0;
        toport[0] = '\0';
        rc = syscfg_get(namespace, "internal_port", toport, sizeof(toport));
        if (0 == rc && '\0' != toport[0])
        {
            internal_port = atoi(toport);
            if (internal_port < 0) internal_port = 0;
        }
        //FIREWALL_DEBUG("PortMapping:Internal Port %s\n" COMMA internal_port);

        // Get last port of the destination range
        char rangesize[10] = "";
        int internal_port_range_size = 0;
        rc = syscfg_get(namespace, "internal_port_range_size", rangesize, sizeof(rangesize));
        if (0 == rc && '\0' != rangesize[0])
        {
            internal_port_range_size = atoi(rangesize);
            if (internal_port_range_size < 0) internal_port_range_size = 0;
        }

        // Get forwarded protocol
        char prot[10];
        prot[0] = '\0';
        rc = syscfg_get(namespace, "protocol", prot, sizeof(prot));
        if (0 != rc || '\0' == prot[0])
        {
            snprintf(prot, sizeof(prot), "%s", "both");
        }
        //FIREWALL_DEBUG("PortMapping:Protocol %s\n" COMMA prot);

        if (internal_port)
        {
            if (internal_port_range_size)
            {
                // range -> range, random port translation
                snprintf(match_internal_port, sizeof(match_internal_port), "%d-%d", internal_port, internal_port+internal_port_range_size);
                snprintf(target_internal_port, sizeof(target_internal_port), ":%d-%d", internal_port, internal_port+internal_port_range_size);
            }
            else
            {
                // range -> one port translation
                snprintf(match_internal_port, sizeof(match_internal_port), "%d", internal_port);
                snprintf(target_internal_port, sizeof(target_internal_port), ":%d", internal_port);
            }
        }
        else
        {
            // no port translation
            snprintf(match_internal_port, sizeof(match_internal_port), "%s-%s", sdport, edport);
        }

        // Add nftable rules for Both/TCP traffic
        if ((0 == strcmp("both", prot) || 0 == strcmp("tcp", prot)))
        {
            if (isNatReady)
            {
                // old rules via iptables
                //fprintf(nat_fp, "-A prerouting_fromwan -p tcp -m tcp -d %s --dport %s:%s -j DNAT --to-destination %s%s\n", natip4, sdport, edport, toip, target_internal_port);
                //fprintf(nat_fp, "-A prerouting_fromlan -p tcp -m tcp -d %s --dport %s:%s -j DNAT --to-destination %s%s\n", natip4, sdport, edport, toip, target_internal_port);
                //fprintf(nat_fp, "-A postrouting_tolan -s %s.0/%s -p tcp -m tcp -d %s --dport %s -j SNAT --to-source %s\n", lan_3_octets, lan_netmask, toip, match_internal_port, natip4);
                //fprintf(filter_fp, "-A wan2lan_forwarding_accept -p tcp -m tcp -d %s --dport %s -j xlog_accept_wan2lan\n", toip, match_internal_port);
                //fprintf(filter_fp, "-A lan2wan_forwarding_accept -p tcp -m tcp -s %s --sport %s -j xlog_accept_lan2wan\n", toip, match_internal_port);

                // new rules via nftables
                //fprintf(filter_fp, "add rule ip v4filter PREROUTING ip daddr %s tcp dport {%s-%s} dnat to %s\n", natip4, sdport, edport, toip);
                fprintf(filter_fp, "add rule ip v4nat PREROUTING ip daddr %s tcp dport {%s-%s} dnat to %s\n", natip4, sdport, edport, toip);
                fprintf(filter_fp, "add rule ip v4nat POSTROUTING ip saddr %s.0/%s ip daddr %s tcp sport {%s} snat to %s\n", lan_3_octets, lan_netmask, toip, match_internal_port, natip4);
                fprintf(filter_fp, "add rule ip v4filter lan2wan ip saddr %s tcp sport {%s} log prefix \"LAN to WAN TCP: \" accept\n", toip, match_internal_port);
                fprintf(filter_fp, "add rule ip v4filter wan2lan ip daddr %s tcp dport {%s} log prefix \"WAN to LAN traffic TCP: \" accept\n", toip, match_internal_port);
             }
        }

        // Add nftable rules for Both/UDP traffic
        if ((0 == strcmp("both", prot) || 0 == strcmp("udp", prot)))
        {
            if (isNatReady)
            {
                // old rules via iptables
                //fprintf(nat_fp,  "-A prerouting_fromwan -p udp -m udp -d %s --dport %s:%s -j DNAT --to-destination %s%s\n", natip4, sdport, edport, toip, target_internal_port);
                //fprintf(nat_fp, "-A prerouting_fromlan -p udp -m udp -d %s --dport %s:%s -j DNAT --to-destination %s%s\n", natip4, sdport, edport, toip, target_internal_port);
                //fprintf(nat_fp, "-A postrouting_tolan -s %s.0/%s -p udp -m udp -d %s --dport %s -j SNAT --to-source %s\n", lan_3_octets, lan_netmask, toip, match_internal_port, natip4);
                //fprintf(filter_fp, "-A wan2lan_forwarding_accept -p udp -m udp -d %s --dport %s -j xlog_accept_wan2lan\n", toip, match_internal_port);
                //fprintf(filter_fp, "-A lan2wan_forwarding_accept -p udp -m udp -s %s --sport %s -j xlog_accept_lan2wan\n", toip, match_internal_port);

                // new rules via nftables
                //fprintf(filter_fp, "add rule ip v4filter PREROUTING ip daddr %s udp dport {%s-%s} dnat to %s\n", natip4, sdport, edport, toip);
                fprintf(filter_fp, "add rule ip v4nat PREROUTING ip daddr %s udp dport {%s-%s} dnat to %s\n", natip4, sdport, edport, toip);
                fprintf(filter_fp, "add rule ip v4nat POSTROUTING ip saddr %s.0/%s ip daddr %s udp sport {%s} snat to %s\n", lan_3_octets, lan_netmask, toip, match_internal_port, natip4);
                fprintf(filter_fp, "add rule ip v4filter lan2wan ip saddr %s udp sport {%s} log prefix \"LAN to WAN TCP: \" accept\n", toip, match_internal_port);
                fprintf(filter_fp, "add rule ip v4filter wan2lan ip daddr %s udp dport {%s} log prefix \"WAN to LAN traffic TCP: \" accept\n", toip, match_internal_port);
            }
        }
    }

PortRangeForwardNext:
   //FIREWALL_DEBUG("Exiting do_port_range_forwarding\n");
   fclose(filter_fp);
   return (0);
}

/*
 * Name           :  service_start
 * Purpose        :  Start firewall service
 * Parameters     :
 *    None        :
 * Return Values  :
 *    0           : Success
 *    < 0         : Error code
 */
static int service_start ()
{
    char *filename = "/tmp/.nft";
    FILE *fp = fopen(filename, "w");

    if (NULL == fp)
    {
        return (-2);
    }
    fprintf(fp, "flush ruleset\n");
    fclose(fp);

    sysevent_set(sysevent_fd, sysevent_token, "firewall-status", "starting", 0);

    // Prepare global configurations :
    prepare_globals_from_configuration();
    prepare_filter_firewall(filename);

    // Prepare nat rules
    prepare_nat_firewall(filename);
    do_lanattack(filename);
    do_wanattack(filename);

    // Prepare ipv4 firewall rules
    prepare_ipv4_firewall(filename);

    v_secure_system("nft -f /tmp/.nft");

    sysevent_set(sysevent_fd, sysevent_token, "firewall-status", "started", 0);

    return 0;
}

/*
 * Purpose        : Instantiate ipv4 and ipv6 firewall
 * Parameters     :
 *    argc        :
 *    argv        :
 * Return Values  :
 *    0           : Success
 *   -1           : Problem with system intialization
 */
int main(int argc, char **argv)
{
    int rc = 0;

    rc = service_init(argc, argv);
    if (rc < 0)
    {
        return -1;
    }

    service_start();

    return 0;
}
