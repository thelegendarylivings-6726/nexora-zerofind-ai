"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {isPublicIPv4}=require("../lib/web-assessment");
test("rejects private, loopback, link-local and reserved IPv4 ranges",()=>{
 for(const ip of ["127.0.0.1","10.0.0.1","172.16.0.1","192.168.1.1","169.254.1.1","100.64.0.1","224.0.0.1","198.51.100.2"])assert.equal(isPublicIPv4(ip),false,ip);
});
test("accepts ordinary public IPv4 addresses",()=>{
 for(const ip of ["1.1.1.1","8.8.8.8","93.184.216.34"])assert.equal(isPublicIPv4(ip),true,ip);
});
