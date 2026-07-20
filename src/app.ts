import {
  App,
  Aws,
  CfnOutput,
  Fn,
  Stack,
  Tags,
  aws_budgets as budgets,
  aws_ec2 as ec2,
  aws_iam as iam,
} from 'aws-cdk-lib';

import type { VpnConfig } from './config.js';
import { CDK_STACK_ID } from './cdk-stack.js';
import { renderServerUserData } from './server-user-data.js';

export interface CdkApp {
  app: App;
  stack: Stack;
}

function firstPublicSubnetCidr(vpcCidr: string): string {
  return `${vpcCidr.slice(0, vpcCidr.lastIndexOf('/'))}/28`;
}

function addBudget(stack: Stack, config: VpnConfig): void {
  if (config.budget === undefined) {
    return;
  }

  const subscriber = {
    address: config.budget.email,
    subscriptionType: 'EMAIL',
  };

  new budgets.CfnBudget(stack, 'MonthlyBudget', {
    budget: {
      budgetLimit: { amount: config.budget.monthlyUsd, unit: 'USD' },
      budgetName: `${config.stackName}-monthly`,
      budgetType: 'COST',
      timeUnit: 'MONTHLY',
    },
    notificationsWithSubscribers: [
      {
        notification: {
          comparisonOperator: 'GREATER_THAN',
          notificationType: 'ACTUAL',
          threshold: 80,
          thresholdType: 'PERCENTAGE',
        },
        subscribers: [subscriber],
      },
      {
        notification: {
          comparisonOperator: 'GREATER_THAN',
          notificationType: 'FORECASTED',
          threshold: 100,
          thresholdType: 'PERCENTAGE',
        },
        subscribers: [subscriber],
      },
    ],
    resourceTags: [{ key: 'Project', value: 'personal-aws-vpn' }],
  });
}

export function createCdkApp(
  config: VpnConfig,
  clientPublicKey: string,
): CdkApp {
  const app = new App();
  const stack = new Stack(app, CDK_STACK_ID, {
    env: { region: config.awsRegion },
    stackName: config.stackName,
    tags: { Project: 'personal-aws-vpn' },
  });
  Tags.of(stack).add('Project', 'personal-aws-vpn');

  const vpc = new ec2.CfnVPC(stack, 'Vpc', {
    cidrBlock: config.vpcCidr,
    enableDnsHostnames: true,
    enableDnsSupport: true,
  });
  const subnet = new ec2.CfnSubnet(stack, 'PublicSubnet', {
    cidrBlock: firstPublicSubnetCidr(config.vpcCidr),
    mapPublicIpOnLaunch: true,
    vpcId: vpc.ref,
  });
  const internetGateway = new ec2.CfnInternetGateway(stack, 'InternetGateway');
  const gatewayAttachment = new ec2.CfnVPCGatewayAttachment(
    stack,
    'InternetGatewayAttachment',
    {
      internetGatewayId: internetGateway.ref,
      vpcId: vpc.ref,
    },
  );
  const routeTable = new ec2.CfnRouteTable(stack, 'PublicRouteTable', {
    vpcId: vpc.ref,
  });
  const routeTableAssociation = new ec2.CfnSubnetRouteTableAssociation(
    stack,
    'PublicSubnetRouteTableAssociation',
    {
      routeTableId: routeTable.ref,
      subnetId: subnet.ref,
    },
  );
  const internetRoute = new ec2.CfnRoute(stack, 'InternetRoute', {
    destinationCidrBlock: '0.0.0.0/0',
    gatewayId: internetGateway.ref,
    routeTableId: routeTable.ref,
  });
  internetRoute.addDependency(gatewayAttachment);

  const securityGroup = new ec2.CfnSecurityGroup(stack, 'VpnSecurityGroup', {
    groupDescription: 'WireGuard UDP ingress and outbound internet access',
    securityGroupEgress: [{ cidrIp: '0.0.0.0/0', ipProtocol: '-1' }],
    securityGroupIngress: [
      {
        cidrIp: config.ingressCidr,
        description: 'WireGuard UDP',
        fromPort: config.wireguardPort,
        ipProtocol: 'udp',
        toPort: config.wireguardPort,
      },
    ],
    vpcId: vpc.ref,
  });

  const instanceRole = new iam.CfnRole(stack, 'InstanceRole', {
    assumeRolePolicyDocument: {
      Statement: [
        {
          Action: 'sts:AssumeRole',
          Effect: 'Allow',
          Principal: { Service: 'ec2.amazonaws.com' },
        },
      ],
      Version: '2012-10-17',
    },
    managedPolicyArns: [
      Fn.join('', [
        'arn:',
        Aws.PARTITION,
        ':iam::aws:policy/AmazonSSMManagedInstanceCore',
      ]),
    ],
  });
  const instanceProfile = new iam.CfnInstanceProfile(stack, 'InstanceProfile', {
    roles: [instanceRole.ref],
  });

  const userData = renderServerUserData({
    clientIpv4: config.clientIpv4,
    clientIpv6: config.clientIpv6,
    clientPublicKey,
    serverIpv4: config.serverIpv4,
    serverIpv6: config.serverIpv6,
    vpnIpv4Cidr: config.vpnIpv4Cidr,
    vpnIpv6Cidr: config.vpnIpv6Cidr,
    wireguardMtu: config.wireguardMtu,
    wireguardPort: config.wireguardPort,
  });
  const instance = new ec2.CfnInstance(stack, 'VpnInstance', {
    blockDeviceMappings: [
      {
        deviceName: '/dev/xvda',
        ebs: {
          deleteOnTermination: true,
          encrypted: true,
          volumeSize: config.rootVolumeGiB,
          volumeType: 'gp3',
        },
      },
    ],
    iamInstanceProfile: instanceProfile.ref,
    imageId:
      '{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64}}',
    instanceType: config.instanceType,
    metadataOptions: { httpEndpoint: 'enabled', httpTokens: 'required' },
    monitoring: false,
    networkInterfaces: [
      {
        associatePublicIpAddress: true,
        deleteOnTermination: true,
        deviceIndex: '0',
        groupSet: [securityGroup.ref],
        subnetId: subnet.ref,
      },
    ],
    sourceDestCheck: false,
    tags: [{ key: 'Name', value: `${config.stackName}-server` }],
    userData: Fn.base64(userData),
  });
  instance.addDependency(internetRoute);
  instance.addDependency(routeTableAssociation);

  new CfnOutput(stack, 'InstanceId', { value: instance.ref });
  new CfnOutput(stack, 'PublicIpAddress', { value: instance.attrPublicIp });
  new CfnOutput(stack, 'WireGuardPort', {
    value: String(config.wireguardPort),
  });

  addBudget(stack, config);

  return { app, stack };
}
