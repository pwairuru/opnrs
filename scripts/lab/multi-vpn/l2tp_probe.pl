#!/usr/bin/perl
# Minimal L2TPv2 (RFC 2661) control-channel probe for the OPNrs multi-VM lab.
#
# Sends SCCRQ from the transit IPv4 source address, validates the SCCRP
# (Message Type 2, assigned tunnel ID, protocol version), sends SCCCN to
# complete the control connection, then sends StopCCN to tear it down.
# This is not a PPP/L2TP data-plane client; it proves the server accepts a
# real L2TPv2 control connection when no OpenBSD base L2TP client exists.
#
# Usage: perl l2tp_probe.pl <server-ip> <server-port> [source-ip] [timeout-sec]
use strict;
use warnings;
use IO::Socket::INET;
use IO::Select;

my ($server, $port, $source, $timeout) = @ARGV;
die "usage: perl l2tp_probe.pl <server-ip> <server-port> [source-ip] [timeout-sec]\n"
    unless defined $server && defined $port && $port =~ /^\d+$/;
$source = '' unless defined $source;
$timeout = 5 unless defined $timeout && $timeout =~ /^\d+$/;

sub avp {
    my ($type, $value, $mandatory) = @_;
    my $flags = ($mandatory ? 0x8000 : 0) | (6 + length($value));
    return pack('nnn', $flags, 0, $type) . $value;
}

sub control {
    my ($tunnel_id, $session_id, $ns, $nr, $avps) = @_;
    my $length = 12 + length($avps);
    return pack('nnnnnn', 0xC802, $length, $tunnel_id, $session_id, $ns, $nr) . $avps;
}

my %socket_args = (
    PeerAddr => $server,
    PeerPort => $port,
    Proto    => 'udp',
);
$socket_args{LocalAddr} = $source if $source ne '';
my $sock = IO::Socket::INET->new(%socket_args)
    or die "cannot create UDP socket to $server:$port: $!\n";
my $sel = IO::Select->new($sock);

my $my_tunnel_id = 1;
my $sccrq_avps =
    avp(0, pack('n', 1), 1) .                 # Message Type = SCCRQ
    avp(2, pack('n', 0x0100), 1) .            # Protocol Version 1.0
    avp(3, pack('N', 0x00000001), 1) .        # Framing Capabilities: sync
    avp(7, 'opnrs-peer', 1) .                 # Host Name
    avp(8, 'opnrs-lab', 0) .                  # Vendor Name
    avp(9, pack('n', $my_tunnel_id), 1) .     # Assigned Tunnel ID
    avp(10, pack('n', 16), 1);                # Receive Window Size
my $sccrq = control(0, 0, 0, 0, $sccrq_avps);
send($sock, $sccrq, 0) == length($sccrq)
    or die "failed to send SCCRQ to $server:$port: $!\n";

my $deadline = time() + $timeout;
my ($peer_tunnel_id, $reply_ns, $reply_nr);
my $got_reply = 0;
while (time() < $deadline) {
    my @ready = $sel->can_read(1);
    next unless @ready;
    my $buf = '';
    recv($sock, $buf, 4096, 0)
        or next;
    next if length($buf) < 12;
    my ($flags_ver, $length, $tid, $sid, $ns, $nr) = unpack('nnnnnn', substr($buf, 0, 12));
    next unless ($flags_ver & 0x8000);        # control message
    next unless ($flags_ver & 0x0FFF) == 0x0802; # T+L+S, version 2
    $length = length($buf) if $length > length($buf) || $length < 12;
    my $pos = 12;
    my ($msg_type, $proto_ver, $assigned_tid, $receive_window);
    while ($pos + 6 <= $length) {
        my ($fl, $vendor, $type) = unpack('nnn', substr($buf, $pos, 6));
        my $alen = $fl & 0x03FF;
        last if $alen < 6 || $pos + $alen > $length;
        my $value = substr($buf, $pos + 6, $alen - 6);
        $pos += $alen;
        next if $vendor != 0;
        if ($type == 0 && length($value) == 2) {
            $msg_type = unpack('n', $value);
        } elsif ($type == 2 && length($value) == 2) {
            $proto_ver = unpack('n', $value);
        } elsif ($type == 9 && length($value) == 2) {
            $assigned_tid = unpack('n', $value);
        } elsif ($type == 10 && length($value) == 2) {
            $receive_window = unpack('n', $value);
        }
    }
    next unless defined $msg_type;
    if ($msg_type == 4) {
        die "npppd sent StopCCN (message type 4) instead of SCCRP\n";
    }
    next unless $msg_type == 2;
    die "SCCRP missing Assigned Tunnel ID AVP\n"
        unless defined $assigned_tid && $assigned_tid != 0;
    die "SCCRP Protocol Version was " . (defined $proto_ver ? sprintf('0x%04x', $proto_ver) : 'missing') . "\n"
        unless defined $proto_ver && $proto_ver == 0x0100;
    $peer_tunnel_id = $assigned_tid;
    $reply_ns = $ns;
    $reply_nr = $nr;
    $got_reply = 1;
    printf "L2TP SCCRP received: message-type=%d protocol-version=0x%04x assigned-tunnel-id=%d receive-window=%s header-tunnel-id=%d ns=%d nr=%d\n",
        $msg_type, $proto_ver, $assigned_tid,
        (defined $receive_window ? $receive_window : 'absent'), $tid, $ns, $nr;
    last;
}
die "timed out waiting for L2TP SCCRP from $server:$port\n" unless $got_reply;

# Complete the control connection with SCCCN (Message Type 3).
my $scccn = control($peer_tunnel_id, 0, 1, 1, avp(0, pack('n', 3), 1));
send($sock, $scccn, 0) == length($scccn)
    or die "failed to send SCCCN: $!\n";
print "L2TP SCCCN sent: message-type=3 tunnel-id=$peer_tunnel_id\n";

# Tear the tunnel down cleanly with StopCCN (Message Type 4, Result Code 1).
my $stopccn = control($peer_tunnel_id, 0, 2, 1,
    avp(0, pack('n', 4), 1) .
    avp(1, pack('n', 1), 1) .
    avp(9, pack('n', $my_tunnel_id), 1));
send($sock, $stopccn, 0) == length($stopccn)
    or die "failed to send StopCCN: $!\n";
print "L2TP control connection established and closed cleanly with npppd\n";
exit 0;
