import UAParser from 'ua-parser-js';
import geoip from 'geoip-lite';
import { Request } from 'express';
import { DeviceInfo } from '../types';
import { CryptoUtils } from './crypto';

export class DeviceInfoExtractor {
  /**
   * Extract device information from request
   */
  static extract(req: Request): DeviceInfo {
    const userAgent = req.headers['user-agent'] || '';
    const ip = this.getClientIp(req);
    const geo = geoip.lookup(ip);

    const parser = new UAParser(userAgent);
    const device = parser.getDevice();
    const os = parser.getOS();
    const browser = parser.getBrowser();

    const deviceName = this.generateDeviceName(device, os, browser);
    const fingerprint = CryptoUtils.generateDeviceFingerprint(
      userAgent,
      ip,
      req.headers['accept-language'] as string
    );

    return {
      fingerprint,
      name: deviceName,
      userAgent,
      ip,
      country: geo?.country,
      city: geo?.city,
      latitude: geo?.ll[0],
      longitude: geo?.ll[1],
    };
  }

  /**
   * Get client IP address
   */
  private static getClientIp(req: Request): string {
    const forwarded = req.headers['x-forwarded-for'];
    if (typeof forwarded === 'string') {
      return forwarded.split(',')[0].trim();
    }
    return req.socket.remoteAddress || '0.0.0.0';
  }

  /**
   * Generate a human-readable device name
   */
  private static generateDeviceName(
    device: UAParser.IDevice,
    os: UAParser.IOS,
    browser: UAParser.IBrowser
  ): string {
    const parts: string[] = [];

    if (browser.name) {
      parts.push(browser.name);
      if (browser.version) {
        parts.push(browser.version.split('.')[0]);
      }
    }

    if (os.name) {
      parts.push(`on ${os.name}`);
    }

    if (device.vendor || device.model) {
      const deviceStr = [device.vendor, device.model].filter(Boolean).join(' ');
      parts.push(`(${deviceStr})`);
    } else if (device.type) {
      parts.push(`(${device.type})`);
    }

    return parts.join(' ') || 'Unknown Device';
  }

  /**
   * Calculate distance between two coordinates in kilometers
   */
  static calculateDistance(
    lat1: number,
    lon1: number,
    lat2: number,
    lon2: number
  ): number {
    const R = 6371; // Earth's radius in km
    const dLat = this.toRad(lat2 - lat1);
    const dLon = this.toRad(lon2 - lon1);
    const a =
      Math.sin(dLat / 2) * Math.sin(dLat / 2) +
      Math.cos(this.toRad(lat1)) *
        Math.cos(this.toRad(lat2)) *
        Math.sin(dLon / 2) *
        Math.sin(dLon / 2);
    const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    return R * c;
  }

  private static toRad(degrees: number): number {
    return degrees * (Math.PI / 180);
  }
}
