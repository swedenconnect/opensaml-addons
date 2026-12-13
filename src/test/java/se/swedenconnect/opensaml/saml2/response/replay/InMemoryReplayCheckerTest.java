/*
 * Copyright 2016-2026 Sweden Connect
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package se.swedenconnect.opensaml.saml2.response.replay;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import se.swedenconnect.opensaml.OpenSAMLTestBase;

/**
 * Test cases for {@link InMemoryReplayChecker}.
 *
 * @author Martin Lindström
 */
class InMemoryReplayCheckerTest extends OpenSAMLTestBase {

  @Test
  void testReplay() throws Exception {
    final InMemoryReplayChecker checker = new InMemoryReplayChecker();
    checker.checkReplay("_id1");
    Assertions.assertThrows(MessageReplayException.class, () -> checker.checkReplay("_id1"));
  }

  @Test
  void testReplayAfterExpiry() throws Exception {
    final InMemoryReplayChecker checker = new InMemoryReplayChecker();
    checker.setReplayCacheExpiration(50);
    checker.checkReplay("_id1");
    Thread.sleep(100);

    // The ID has expired, so it is accepted again, but it must be stored again.
    checker.checkReplay("_id1");
    Assertions.assertThrows(MessageReplayException.class, () -> checker.checkReplay("_id1"));
  }

}
