import asyncio
import random
from ipaddress import ip_address

from .libbann_check import banner_check


class RsBannerChecker:
    async def async_banner_check(self, *, ip: str, port: int, delay: str) -> str:
        if ip_address(ip).is_private:
            return await asyncio.to_thread(banner_check, host=ip, port=port)
        else:
            if delay == "random":
                await asyncio.sleep(random.random())
                return await asyncio.to_thread(banner_check, host=ip, port=port)
            if delay.replace(".", "", 1).isdigit():
                await asyncio.sleep(float(delay))
                return await asyncio.to_thread(banner_check, host=ip, port=port)
            else:
                raise ValueError("delay must be float or 'random'")
