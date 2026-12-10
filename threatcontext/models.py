from typing import Literal

from pydantic import BaseModel

IocType = Literal[
    "file",
    "directory",
    "url",
    "domain-name",
    "ipv4-addr",
    "ipv6-addr",
    "mac-addr",
    "network-traffic",
    "email-addr",
    "email-message",
    "user-account",
    "process",
    "software",
    "windows-registry-key",
    "mutex",
    "autonomous-system",
    "artifact",
    "x509-certificate",
]


class IoC(BaseModel):
    ioc_type: IocType
    ioc_content: str


class IoCReport(BaseModel):
    ioc_found: list[IoC]
