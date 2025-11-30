import asyncio
import random
from ipaddress import ip_address

from .libbann_check import banner_check


class RsBannerChecker:
    async def async_banner_check(self, *, ip: str, port: int) -> str:
        if ip_address(ip).is_private:
            return await asyncio.to_thread(banner_check, host=ip, port=port)
        else:
            await asyncio.sleep(random.random())
            return await asyncio.to_thread(banner_check, host=ip, port=port)
