// A genuine attestation signed by the Primus attestor for GET https://api.github.com/users/octocat (public data, no credentials).
export const REAL_ATTESTATION = {
  "recipient": "0x0000000000000000000000000000000000000000",
  "request": {
    "url": "https://api.github.com/users/octocat",
    "header": "",
    "method": "GET",
    "body": ""
  },
  "reponseResolve": [
    {
      "keyName": "login",
      "parseType": "",
      "parsePath": "$.login"
    },
    {
      "keyName": "followers",
      "parseType": "",
      "parsePath": "$.followers"
    }
  ],
  "data": "{\"followers\":\"25723\",\"login\":\"octocat\"}",
  "attConditions": "[{\"op\":\"REVEAL_STRING\",\"field\":\"$.login\",\"reveal_id\":\"login\"},{\"op\":\"REVEAL_STRING\",\"field\":\"$.followers\",\"reveal_id\":\"followers\"}]",
  "timestamp": 1797786095219,
  "additionParams": "{\"algorithmType\":\"proxytls\"}",
  "attestors": [
    {
      "attestorAddr": "0x5ed3176045f68617b0958a61ac1868875c98c14d",
      "url": "https://primuslabs.xyz"
    }
  ],
  "signatures": [
    "0x5d252bf1841741531c4be037dfb29cbba5e046dabc779d535cc06546f2d04f0b5f5132b5e7f13db05bf21efb5304ccd58b84b1ae76ddb2377404ebf857cffbc81b"
  ]
};
