/*
 * Copyright 2014-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.session;

import org.springframework.session.config.annotation.web.http.SpringHttpSessionConfiguration;
import org.springframework.util.DigestUtils;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;

public final class KylinCustomSessionIdGenerator implements SessionIdGenerator {

	private static final KylinCustomSessionIdGenerator INSTANCE = new KylinCustomSessionIdGenerator();

	private KylinCustomSessionIdGenerator() {
	}

	@Override
	public String generate() {
		String id;
		if (SpringHttpSessionConfiguration.secureRandomCreateEnabled) {
			byte[] salt1 = new byte[36];
			byte[] salt2 = new byte[36];
			SecureRandom secureRandom = new SecureRandom();
			secureRandom.setSeed(System.currentTimeMillis());
			secureRandom.nextBytes(salt1);
			secureRandom.nextBytes(salt2);
			id = DigestUtils.md5DigestAsHex(salt1) + DigestUtils.md5DigestAsHex(salt2);
		}
		else {
			id = UUID.randomUUID().toString();
		}

		if (SpringHttpSessionConfiguration.jdbcEncodeEnable) {
			return new String(Base64.getEncoder().encode(id.getBytes()));
		}

		return id;
	}

	public static KylinCustomSessionIdGenerator getInstance() {
		return INSTANCE;
	}
}
