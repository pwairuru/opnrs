#!/usr/bin/perl
# Holding echo listener for the live DDoS data-plane test.
# Usage: perl ddos_listener.pl PORT [PORT ...]
#
# Accepts TCP connections on every port, echoes received bytes so the client
# can prove end-to-end establishment (a blocked handshake may still let the
# client's connect() return after SYN-ACK), and keeps connections open until
# killed.
use strict;
use warnings;
use IO::Socket::INET;
use IO::Select;

$| = 1;
$SIG{PIPE} = 'IGNORE';

my @ports = @ARGV;
die "usage: $0 PORT [PORT ...]\n" unless @ports;

my @listeners;
my $select = IO::Select->new;
for my $port (@ports) {
    my $sock = IO::Socket::INET->new(
        LocalAddr => '0.0.0.0',
        LocalPort => $port,
        Proto     => 'tcp',
        Listen    => 16,
        ReuseAddr => 1,
    ) or die "cannot listen on port $port: $!\n";
    push @listeners, $sock;
    $select->add($sock);
}

my %clients;
while (1) {
    my @ready = $select->can_read;
    for my $handle (@ready) {
        if (!exists $clients{$handle}) {
            my $client = $handle->accept;
            next unless $client;
            $clients{$client} = 1;
            $select->add($client);
            next;
        }
        my $buf = '';
        my $n = sysread($handle, $buf, 4096);
        if (!defined $n || $n == 0) {
            $select->remove($handle);
            delete $clients{$handle};
            close $handle;
            next;
        }
        my $off = 0;
        while ($off < length($buf)) {
            my $w = syswrite($handle, $buf, length($buf) - $off, $off);
            last if !defined $w;
            $off += $w;
        }
    }
}
