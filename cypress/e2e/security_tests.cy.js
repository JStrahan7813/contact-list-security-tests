/**
 * Feature: Contact List Security and Data Privacy Checks
 * * As the system security administrator,
 * I want to ensure user accounts are protected against unauthorized entry,
 * So that customer personal information remains strictly private and isolated.
 */
describe('Contact List Security Tests', () => {
  const baseUrl = 'https://thinking-tester-contact-list.herokuapp.com';
  
  // Helper functions to mimic Postman dynamic variables
  const getRandomString = () => Math.random().toString(36).substring(2, 10);
  const getRandomEmail = () => `user_${getRandomString()}@example.com`.toLowerCase();

  // =========================================================================
  // SECTION 1: AUTHENTICATION & LOGIN SCENARIOS
  // =========================================================================
  describe('Authentication Tests', () => {
    
    describe('Login Tests', () => {
      let testUser = {
        firstName: `First_${getRandomString()}`,
        lastName: `Last_${getRandomString()}`,
        email: getRandomEmail(),
        password: 'Password123'
      };
      let token = '';

      /**
       * Scenario: A brand new account can be registered and logged out successfully
       * Given a new user account is created with a unique email and password
       */
      it('Setup: Add User', () => {
        cy.request({
          method: 'POST',
          url: `${baseUrl}/users`,
          body: testUser
        }).then((response) => {
          expect(response.status).to.eq(201);
          expect(response.body).to.have.property('token');
          token = response.body.token;
        });
      });

      /**
       * When the user requests to log out of the application
       * Then the system successfully logs the user out and revokes their session
       */
      it('Setup: Log Out User', () => {
        cy.request({
          method: 'POST',
          url: `${baseUrl}/users/logout`,
          headers: { Authorization: `Bearer ${token}` }
        }).then((response) => {
          expect(response.status).to.eq(200);
        });
      });

      // Matrix of negative authentication scenarios
      const authMatrix = [
        { name: 'Empty|Empty', email: '', password: '' },
        { name: 'Empty|Incorrect', email: '', password: 'wrongwrong' },
        { name: 'Empty|Wrong Case', email: '', password: 'password123' },
        { name: 'Empty|Correct', email: '', password: 'Password123' },
        { name: 'Incorrect|Empty', email: 'wrong@wrong.com', password: '' },
        { name: 'Incorrect|Incorrect', email: 'wrong@wrong.com', password: 'wrongwrong' },
        { name: 'Incorrect|Wrong Case', email: 'wrong@wrong.com', password: 'password123' },
        { name: 'Incorrect|Correct', email: 'wrong@wrong.com', password: 'Password123' },
        { name: 'Correct|Empty', email: testUser.email, password: '' },
        { name: 'Correct|Incorrect', email: testUser.email, password: 'wrongwrong' },
        { name: 'Correct|Wrong Case', email: testUser.email, password: 'password123' }
      ];

      /**
       * Scenario Outline: System rejects invalid login attempts to prevent brute-forcing
       * Given a user account exists with a valid email and password
       * When the user attempts to log in with an "<email_input>" and "<password_input>"
       * Then the system rejects the login attempt with an unauthorized error
       */
      authMatrix.forEach((scenario) => {
        it(`Login Scenario: ${scenario.name}`, () => {
          cy.request({
            method: 'POST',
            url: `${baseUrl}/users/login`,
            body: { email: scenario.email, password: scenario.password },
            failOnStatusCode: false
          }).then((response) => {
            expect(response.status).to.eq(401);
          });
        });
      });

      // Log back in to allow clean script wrap up
      it('Cleanup: Log In User', () => {
        cy.request({
          method: 'POST',
          url: `${baseUrl}/users/login`,
          body: { email: testUser.email, password: testUser.password }
        }).then((response) => {
          expect(response.status).to.eq(200);
          token = response.body.token;
        });
      });

      // Delete the user account
      it('Cleanup: Delete User', () => {
        cy.request({
          method: 'DELETE',
          url: `${baseUrl}/users/me`,
          headers: { Authorization: `Bearer ${token}` }
        }).then((response) => {
          expect(response.status).to.eq(200);
        });
      });
    });

    // =========================================================================
    // SECTION 2: ACCESS KEY & TOKEN ENFORCEMENT
    // =========================================================================
    describe('Token Tests', () => {
      let token = '';
      let contactId = '';
      let fakeJwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJfaWQiOiI2MDI1ZTA0NDk0Mjk1MjEyOTE1NTIzMzgiLCJpYXQiOjE2MTMwOTQ5OTV9.uCH2wHB4zoq5OAjSY5JmpTLYnjEeQEhu8JhwUqO7yK8';
      
      let testUser = {
        firstName: `First_${getRandomString()}`,
        lastName: `Last_${getRandomString()}`,
        email: getRandomEmail(),
        password: `Pass_${getRandomString()}`
      };

      // Create user context for access token checks
      it('Setup: Add User', () => {
        cy.request({
          method: 'POST',
          url: `${baseUrl}/users`,
          body: testUser
        }).then((response) => {
          expect(response.status).to.eq(201);
          token = response.body.token;
        });
      });

      // Set up a valid record in the database
      it('Setup: Add Contact', () => {
        cy.request({
          method: 'POST',
          url: `${baseUrl}/contacts`,
          headers: { Authorization: `Bearer ${token}` },
          body: {
            firstName: "Prunella", lastName: "Prunewhip", birthdate: "1977-07-04",
            email: "foo@bar.com", phone: "8005551000", street1: "1 Main St.",
            street2: "Apartment Q", city: "Anytown", stateProvince: "KS",
            postalCode: "12345", country: "USA"
          }
        }).then((response) => {
          expect(response.status).to.eq(201);
          contactId = response.body._id;
        });
      });

      // Matrix to test missing, fake, and garbled authentication headers
      const tokenScenarios = [
        { type: 'Missing Token', headers: {} },
        { type: 'Token Not Found', headers: { Authorization: `Bearer ${fakeJwt}` } },
        { type: 'Invalid Token', headers: { Authorization: 'Bearer FOO' } }
      ];

      /**
       * Scenario Outline: Restricting data access when security keys are missing or forged
       * Given a valid contact record exists in the system database
       * When a request is sent to "<action_type>" data using "<token_type>"
       * Then the system blocks the request and returns an unauthorized access error
       */
      tokenScenarios.forEach((scenario) => {
        it(`Add Contact: ${scenario.type}`, () => {
          cy.request({
            method: 'POST',
            url: `${baseUrl}/contacts`,
            headers: scenario.headers,
            body: { firstName: "Prunella", lastName: "Prunewhip" },
            failOnStatusCode: false
          }).then((res) => expect(res.status).to.eq(401));
        });

        it(`Get Contact List: ${scenario.type}`, () => {
          cy.request({
            method: 'GET',
            url: `${baseUrl}/contacts`,
            headers: scenario.headers,
            failOnStatusCode: false
          }).then((res) => expect(res.status).to.eq(401));
        });

        it(`Get Contact: ${scenario.type}`, () => {
          cy.request({
            method: 'GET',
            url: `${baseUrl}/contacts/${contactId}`,
            headers: scenario.headers,
            failOnStatusCode: false
          }).then((res) => expect(res.status).to.eq(401));
        });

        it(`Update Contact: ${scenario.type}`, () => {
          cy.request({
            method: 'PUT',
            url: `${baseUrl}/contacts/${contactId}`,
            headers: scenario.headers,
            body: { firstName: "Joe", lastName: "Schmoe" },
            failOnStatusCode: false
          }).then((res) => expect(res.status).to.eq(401));
        });

        it(`Partial Update Contact: ${scenario.type}`, () => {
          cy.request({
            method: 'PATCH',
            url: `${baseUrl}/contacts/${contactId}`,
            headers: scenario.headers,
            body: { firstName: "Kristin" },
            failOnStatusCode: false
          }).then((res) => expect(res.status).to.eq(401));
        });

        it(`Delete Contact: ${scenario.type}`, () => {
          cy.request({
            method: 'DELETE',
            url: `${baseUrl}/contacts/${contactId}`,
            headers: scenario.headers,
            failOnStatusCode: false
          }).then((res) => expect(res.status).to.eq(401));
        });
      });

      // Cleanup contact
      it('Cleanup: Delete Contact', () => {
        cy.request({
          method: 'DELETE',
          url: `${baseUrl}/contacts/${contactId}`,
          headers: { Authorization: `Bearer ${token}` }
        }).then((response) => {
          expect(response.status).to.eq(200);
          expect(response.body).to.eq('Contact deleted');
        });
      });

      // Cleanup user
      it('Cleanup: Delete User', () => {
        cy.request({
          method: 'DELETE',
          url: `${baseUrl}/users/me`,
          headers: { Authorization: `Bearer ${token}` }
        }).then((response) => {
          expect(response.status).to.eq(200);
        });
      });
    });
  });

  // =========================================================================
  // SECTION 3: DATA PRIVACY & CROSS-USER ISOLATION (BOLA / IDOR)
  // =========================================================================
  describe('Authorization Tests', () => {
    let token1 = '';
    let token2 = '';
    let contactId1 = '';
    let contactId2 = '';

    // Create User 1
    it('Setup: Add User 1', () => {
      cy.request({
        method: 'POST',
        url: `${baseUrl}/users`,
        body: { firstName: 'Test', lastName: 'User1', email: getRandomEmail(), password: getRandomString() }
      }).then((res) => {
        expect(res.status).to.eq(201);
        token1 = res.body.token;
      });
    });

    // Create User 2
    it('Setup: Add User 2', () => {
      cy.request({
        method: 'POST',
        url: `${baseUrl}/users`,
        body: { firstName: 'Test', lastName: 'User2', email: getRandomEmail(), password: getRandomString() }
      }).then((res) => {
        expect(res.status).to.eq(201);
        token2 = res.body.token;
      });
    });

    /**
     * Scenario: Users can only see their own data on their dashboard
     * Given "User 1" has added "Contact A" to their account
     */
    it('Add Contact 1 (under User 1)', () => {
      cy.request({
        method: 'POST',
        url: `${baseUrl}/contacts`,
        headers: { Authorization: `Bearer ${token1}` },
        body: { firstName: "Prunella", lastName: "Prunewhip" }
      }).then((res) => {
        expect(res.status).to.eq(201);
        contactId1 = res.body._id;
      });
    });

    /**
     * And "User 2" has added "Contact B" to their account
     */
    it('Add Contact 2 (under User 2)', () => {
      cy.request({
        method: 'POST',
        url: `${baseUrl}/contacts`,
        headers: { Authorization: `Bearer ${token2}` },
        body: { firstName: "Joe", lastName: "Schmoe" }
      }).then((res) => {
        expect(res.status).to.eq(201);
        contactId2 = res.body._id;
      });
    });

    /**
     * When "User 1" views their contact directory
     * Then they should see "Contact A" and must not be able to see "Contact B"
     */
    it('Contact List isolation as User 1', () => {
      cy.request({
        method: 'GET',
        url: `${baseUrl}/contacts`,
        headers: { Authorization: `Bearer ${token1}` }
      }).then((res) => {
        expect(res.status).to.eq(200);
        expect(res.body).to.have.lengthOf(1);
        expect(res.body[0]._id).to.eq(contactId1);
      });
    });

    // Verify Dashboard data isolation for User 2
    it('Contact List isolation as User 2', () => {
      cy.request({
        method: 'GET',
        url: `${baseUrl}/contacts`,
        headers: { Authorization: `Bearer ${token2}` }
      }).then((res) => {
        expect(res.status).to.eq(200);
        expect(res.body).to.have.lengthOf(1);
        expect(res.body[0]._id).to.eq(contactId2);
      });
    });

    /**
     * Scenario Outline: Preventing users from tampering with data owned by others
     * Given "User 1" has a private saved contact record
     * And "User 2" is logged into a completely separate account
     */

    // When "User 2" attempts to "Read/View the details of" User 1's private contact
    // Then the system thwarts the attack and hides the record by returning a "Not Found" error
    it('BOLA / IDOR Check: Read Contact 1 as User 2 (Should Fail)', () => {
      cy.request({
        method: 'GET',
        url: `${baseUrl}/contacts/${contactId1}`,
        headers: { Authorization: `Bearer ${token2}` },
        failOnStatusCode: false
      }).then((res) => expect(res.status).to.eq(404));
    });

    // Cross-user reading check (User 1 trying to read User 2's data)
    it('BOLA / IDOR Check: Read Contact 2 as User 1 (Should Fail)', () => {
      cy.request({
        method: 'GET',
        url: `${baseUrl}/contacts/${contactId2}`,
        headers: { Authorization: `Bearer ${token1}` },
        failOnStatusCode: false
      }).then((res) => expect(res.status).to.eq(404));
    });

    // When "User 2" attempts to "Overwrite/Update details of" User 1's private contact
    it('BOLA / IDOR Check: Update Contact 1 as User 2 (Should Fail)', () => {
      cy.request({
        method: 'PUT',
        url: `${baseUrl}/contacts/${contactId1}`,
        headers: { Authorization: `Bearer ${token2}` },
        body: { firstName: "Serge", lastName: "Roger" },
        failOnStatusCode: false
      }).then((res) => expect(res.status).to.eq(404));
    });

    // Cross-user modification check (User 1 trying to edit User 2's data)
    it('BOLA / IDOR Check: Update Contact 2 as User 1 (Should Fail)', () => {
      cy.request({
        method: 'PUT',
        url: `${baseUrl}/contacts/${contactId2}`,
        headers: { Authorization: `Bearer ${token1}` },
        body: { firstName: "Serge", lastName: "Roger" },
        failOnStatusCode: false
      }).then((res) => expect(res.status).to.eq(404));
    });

    // When "User 2" attempts to "Partially modify text on" User 1's private contact
    it('BOLA / IDOR Check: Partial Update Contact 1 as User 2 (Should Fail)', () => {
      cy.request({
        method: 'PATCH',
        url: `${baseUrl}/contacts/${contactId1}`,
        headers: { Authorization: `Bearer ${token2}` },
        body: { firstName: "Kristin" },
        failOnStatusCode: false
      }).then((res) => expect(res.status).to.eq(404));
    });

    // Cross-user partial modification check
    it('BOLA / IDOR Check: Partial Update Contact 2 as User 1 (Should Fail)', () => {
      cy.request({
        method: 'PATCH',
        url: `${baseUrl}/contacts/${contactId2}`,
        headers: { Authorization: `Bearer ${token1}` },
        body: { firstName: "Kristin" },
        failOnStatusCode: false
      }).then((res) => expect(res.status).to.eq(404));
    });

    // When "User 2" attempts to "Permanently delete" User 1's private contact
    it('BOLA / IDOR Check: Delete Contact 1 as User 2 (Should Fail)', () => {
      cy.request({
        method: 'DELETE',
        url: `${baseUrl}/contacts/${contactId1}`,
        headers: { Authorization: `Bearer ${token2}` },
        failOnStatusCode: false
      }).then((res) => expect(res.status).to.eq(404));
    });

    // Cross-user deletion check
    it('BOLA / IDOR Check: Delete Contact 2 as User 1 (Should Fail)', () => {
      cy.request({
        method: 'DELETE',
        url: `${baseUrl}/contacts/${contactId2}`,
        headers: { Authorization: `Bearer ${token1}` },
        failOnStatusCode: false
      }).then((res) => expect(res.status).to.eq(404));
    });

    // Housekeeping: Legitimate data cleanups by verified resource owners
    it('Cleanup: Delete Contact 1 as User 1', () => {
      cy.request({
        method: 'DELETE',
        url: `${baseUrl}/contacts/${contactId1}`,
        headers: { Authorization: `Bearer ${token1}` }
      }).then((res) => expect(res.status).to.eq(200));
    });

    it('Cleanup: Delete Contact 2 as User 2', () => {
      cy.request({
        method: 'DELETE',
        url: `${baseUrl}/contacts/${contactId2}`,
        headers: { Authorization: `Bearer ${token2}` }
      }).then((res) => expect(res.status).to.eq(200));
    });

    // Housekeeping: Permanent destruction of test profile dependencies
    it('Cleanup: Delete User 1', () => {
      cy.request({
        method: 'DELETE',
        url: `${baseUrl}/users/me`,
        headers: { Authorization: `Bearer ${token1}` }
      }).then((res) => expect(res.status).to.eq(200));
    });

    it('Cleanup: Delete User 2', () => {
      cy.request({
        method: 'DELETE',
        url: `${baseUrl}/users/me`,
        headers: { Authorization: `Bearer ${token2}` }
      }).then((res) => expect(res.status).to.eq(200));
    });
  });
});