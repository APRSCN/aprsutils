package client

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"
)

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	network := string(c.protocol)
	address := net.JoinHostPort(c.host, strconv.Itoa(c.port))
	if c.dialContext != nil {
		return c.dialContext(ctx, network, address)
	}
	dialer := net.Dialer{}
	if c.localAddrV4 == "" && c.localAddrV6 == "" {
		return dialer.DialContext(ctx, network, address)
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, c.host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no address for %s", c.host)
	}
	for _, ip := range ips {
		local := c.localAddrV6
		if ip.IP.To4() != nil {
			local = c.localAddrV4
		}
		dialer.LocalAddr = nil
		if local != "" {
			localIP := net.ParseIP(local)
			if localIP == nil || (localIP.To4() != nil) != (ip.IP.To4() != nil) {
				return nil, fmt.Errorf("invalid local address %q", local)
			}
			if c.protocol == UDP {
				dialer.LocalAddr = &net.UDPAddr{IP: localIP}
			} else {
				dialer.LocalAddr = &net.TCPAddr{IP: localIP}
			}
		}
		if deadline, ok := ctx.Deadline(); ok {
			dialer.Timeout = max(time.Until(deadline)/time.Duration(len(ips)), time.Millisecond)
		}
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), strconv.Itoa(c.port)))
		if dialErr == nil {
			return conn, nil
		}
		err = dialErr
	}
	return nil, err
}
