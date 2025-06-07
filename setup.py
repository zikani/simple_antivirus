#!/usr/bin/env python3
"""
Setup script for Simple Antivirus.
"""

import os
import sys
from setuptools import setup, find_packages

# Read the contents of requirements.txt
with open('requirements.txt') as f:
    requirements = f.read().splitlines()

setup(
    name="secureshield_antivirus",
    version="1.0.0",
    description="SecureShield Antivirus - A comprehensive antivirus solution",
    long_description=open('README.md').read(),
    long_description_content_type='text/markdown',
    author="SecureShield Team",
    author_email="support@secureshield.antivirus",
    url="https://github.com/yourusername/secureshield-antivirus",
    packages=find_packages(),
    install_requires=requirements,
    entry_points={
        'console_scripts': [
            'simple-antivirus=run_gui:main',
            'secureshield=app.cli:main',
        ],
    },
    include_package_data=True,
    python_requires='>=3.7',
    classifiers=[
        'Development Status :: 3 - Alpha',
        'Intended Audience :: End Users/Desktop',
        'License :: OSI Approved :: MIT License',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.7',
        'Programming Language :: Python :: 3.8',
        'Programming Language :: Python :: 3.9',
        'Programming Language :: Python :: 3.10',
    ],
)
